/**
 * MerkleGuard Cloud Storage Module
 *
 * Handles saving and restoring datasets and integrity reports to/from Supabase:
 *   - `datasets` table: metadata row + raw bytes in Storage bucket `user-files`
 *   - `integrity_reports` table: comparison results
 *
 * All operations are protected by Row Level Security — a user can only read,
 * write, or delete rows and objects where user_id = auth.uid().
 *
 * File size limit: 10 MiB per upload. Enforced before the network call.
 *
 * If any cloud operation fails, it throws an error so callers can display a
 * clear message while the in-session data continues to work normally.
 *
 * Privacy: hashing runs in the browser. Saved files are stored in the user's
 * private cloud account folder ({user_id}/{dataset_id}) in the Supabase
 * Storage bucket, accessible only to the owner via RLS policies.
 */

import { getSupabaseClient } from './auth.js';

const MAX_FILE_BYTES = 10 * 1024 * 1024; // 10 MiB

/** Debounce helper — returns a debounced version of fn. */
function debounce(fn, ms) {
    let timer = null;
    return (...args) => {
        clearTimeout(timer);
        timer = setTimeout(() => fn(...args), ms);
    };
}

// ── Status indicator helpers ───────────────────────────────────────────────

function setSaveIndicator(state) {
    const el = document.getElementById('cloud-save-indicator');
    if (!el) return;
    if (state === 'saving') {
        el.textContent = 'Saving…';
        el.className = 'save-indicator saving';
        el.hidden = false;
    } else if (state === 'saved') {
        el.textContent = 'Saved';
        el.className = 'save-indicator saved';
        el.hidden = false;
        setTimeout(() => { el.hidden = true; }, 3000);
    } else if (state === 'error') {
        el.textContent = 'Save failed — changes kept in session';
        el.className = 'save-indicator error';
        el.hidden = false;
    }
}

// ── Core save / load ───────────────────────────────────────────────────────

/**
 * Saves a dataset to Supabase:
 *  1. Upserts a row in the `datasets` table.
 *  2. Uploads raw bytes to `user-files/{user_id}/{dataset_id}`.
 *
 * @param {object} dataset  — the in-session dataset object
 * @param {string} userId
 * @param {{ isReference?: boolean }} [opts]
 * @returns {Promise<string>} the saved dataset UUID
 */
export async function saveDataset(dataset, userId, opts = {}) {
    const supabase = getSupabaseClient();

    if (dataset.originalSize > MAX_FILE_BYTES) {
        throw new Error(
            `File is ${(dataset.originalSize / 1024 / 1024).toFixed(1)} MiB — ` +
            `maximum allowed size is 10 MiB.`
        );
    }

    setSaveIndicator('saving');

    // ── 1. Upsert dataset metadata row ────────────────────────────────────
    const row = {
        user_id: userId,
        name: dataset.name,
        source_type: dataset.sourceType,
        block_size: dataset.blockSize,
        original_size: dataset.originalSize,
        merkle_root: dataset.tree?.rootHex ?? null,
        block_count: dataset.tree?.blockCount ?? 0,
        is_reference: opts.isReference ?? false,
        updated_at: new Date().toISOString()
    };

    // If we have a cloud id already, use it (upsert by id)
    if (dataset._cloudId) {
        row.id = dataset._cloudId;
    }

    const { data: saved, error: rowErr } = await supabase
        .from('datasets')
        .upsert(row, { onConflict: 'id' })
        .select('id')
        .single();

    if (rowErr) {
        setSaveIndicator('error');
        throw new Error(`Cloud save failed: ${rowErr.message}`);
    }

    const datasetId = saved.id;
    dataset._cloudId = datasetId;

    // ── 2. Upload raw bytes to private storage bucket ─────────────────────
    // Reconstruct full original bytes from blocks (they were chunked in memory)
    const totalBytes = dataset.blocks.reduce((s, b) => s + b.byteLength, 0);
    const merged = new Uint8Array(totalBytes);
    let offset = 0;
    for (const block of dataset.blocks) {
        merged.set(block, offset);
        offset += block.byteLength;
    }

    const storagePath = `${userId}/${datasetId}`;
    const { error: uploadErr } = await supabase.storage
        .from('user-files')
        .upload(storagePath, merged, {
            upsert: true,
            contentType: 'application/octet-stream'
        });

    if (uploadErr) {
        setSaveIndicator('error');
        throw new Error(`File upload failed: ${uploadErr.message}`);
    }

    // Store the path in the row
    await supabase
        .from('datasets')
        .update({ storage_path: storagePath })
        .eq('id', datasetId);

    setSaveIndicator('saved');
    return datasetId;
}

/**
 * Returns the debounced version of saveDataset (500 ms).
 * Use this for auto-save triggers.
 */
export const autoSaveDataset = debounce(async (dataset, userId, opts, onError) => {
    try {
        await saveDataset(dataset, userId, opts);
    } catch (err) {
        setSaveIndicator('error');
        if (onError) onError(err.message);
    }
}, 500);

/**
 * Lists all saved datasets for the current user.
 *
 * @param {string} userId
 * @returns {Promise<Array>}
 */
export async function listDatasets(userId) {
    const { data, error } = await getSupabaseClient()
        .from('datasets')
        .select('id, name, source_type, block_size, original_size, merkle_root, block_count, is_reference, created_at, updated_at')
        .eq('user_id', userId)
        .order('updated_at', { ascending: false });

    if (error) throw new Error(`Failed to load saved datasets: ${error.message}`);
    return data ?? [];
}

/**
 * Downloads a saved dataset's raw bytes from Storage, re-chunks, and
 * rebuilds the Merkle tree in the browser.
 *
 * NEVER trusts the stored root — always recomputes and warns if they differ.
 *
 * @param {string} datasetId
 * @param {string} userId
 * @param {Function} buildMerkleTree
 * @param {Function} chunkBytes
 * @returns {Promise<{ dataset: object, rootMismatch: boolean }>}
 */
export async function openDataset(datasetId, userId, buildMerkleTree, chunkBytes) {
    const supabase = getSupabaseClient();

    // 1. Fetch metadata
    const { data: meta, error: metaErr } = await supabase
        .from('datasets')
        .select('*')
        .eq('id', datasetId)
        .eq('user_id', userId)
        .single();

    if (metaErr) throw new Error(`Could not load dataset: ${metaErr.message}`);

    // 2. Download bytes
    const storagePath = meta.storage_path || `${userId}/${datasetId}`;
    const { data: blob, error: dlErr } = await supabase.storage
        .from('user-files')
        .download(storagePath);

    if (dlErr) throw new Error(`Could not download file: ${dlErr.message}`);

    const rawBytes = new Uint8Array(await blob.arrayBuffer());

    // 3. Re-chunk and rebuild tree
    const chunkResult = chunkBytes(rawBytes, meta.block_size);
    const tree = await buildMerkleTree(chunkResult.blocks);

    const rootMismatch = meta.merkle_root &&
        tree.rootHex &&
        meta.merkle_root !== tree.rootHex;

    const dataset = {
        _cloudId: meta.id,
        sourceType: meta.source_type,
        name: meta.name,
        originalSize: chunkResult.originalSize,
        blockSize: meta.block_size,
        chunkInfo: chunkResult,
        blocks: chunkResult.blocks,
        tree
    };

    return { dataset, rootMismatch };
}

/**
 * Renames a dataset.
 * @param {string} datasetId
 * @param {string} newName
 * @param {string} userId
 */
export async function renameDataset(datasetId, newName, userId) {
    const { error } = await getSupabaseClient()
        .from('datasets')
        .update({ name: newName, updated_at: new Date().toISOString() })
        .eq('id', datasetId)
        .eq('user_id', userId);

    if (error) throw new Error(`Rename failed: ${error.message}`);
}

/**
 * Deletes a dataset row and its storage object.
 * @param {string} datasetId
 * @param {string} userId
 */
export async function deleteDataset(datasetId, userId) {
    const supabase = getSupabaseClient();

    // Delete storage first
    await supabase.storage.from('user-files').remove([`${userId}/${datasetId}`]);

    // Delete row (cascades to integrity_reports)
    const { error } = await supabase
        .from('datasets')
        .delete()
        .eq('id', datasetId)
        .eq('user_id', userId);

    if (error) throw new Error(`Delete failed: ${error.message}`);
}

/**
 * Marks a dataset as the reference baseline for the current user
 * (clears any previous reference flag first).
 *
 * @param {string} datasetId
 * @param {string} userId
 */
export async function setAsReference(datasetId, userId) {
    const supabase = getSupabaseClient();
    // Clear existing references
    await supabase.from('datasets').update({ is_reference: false }).eq('user_id', userId);
    // Set the new reference
    const { error } = await supabase
        .from('datasets')
        .update({ is_reference: true })
        .eq('id', datasetId)
        .eq('user_id', userId);

    if (error) throw new Error(`Failed to set reference: ${error.message}`);
}

/**
 * Saves an integrity report to the `integrity_reports` table.
 *
 * @param {object} report
 * @param {string} userId
 * @param {{ referenceDatasetId?: string, suspectName?: string, blockSize?: number }} opts
 * @returns {Promise<string>} saved report UUID
 */
export async function saveIntegrityReport(report, userId, opts = {}) {
    setSaveIndicator('saving');

    const row = {
        user_id: userId,
        reference_dataset_id: opts.referenceDatasetId ?? null,
        suspect_name: opts.suspectName ?? 'Unknown',
        intact: report.intact,
        modified_blocks: report.modifiedBlocks,
        brute_force_comparisons: report.bruteForceComparisonCount ?? null,
        merkle_comparisons: report.comparisonsCount ?? null
    };

    const { data, error } = await getSupabaseClient()
        .from('integrity_reports')
        .insert(row)
        .select('id')
        .single();

    if (error) {
        setSaveIndicator('error');
        throw new Error(`Failed to save report: ${error.message}`);
    }

    setSaveIndicator('saved');
    return data.id;
}
