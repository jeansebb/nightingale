use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::{Song, SongOrigin, SongsStore, library_db};

fn origin_item_id(origin: &SongOrigin) -> Option<&str> {
    match origin {
        SongOrigin::LocalFile => None,
        SongOrigin::Jellyfin { item_id, .. }
        | SongOrigin::Navidrome { item_id, .. }
        | SongOrigin::Plex { item_id, .. } => Some(item_id),
        SongOrigin::Plugin { ref_id, .. } => Some(ref_id),
    }
}

/// Re-read a queued song from the library. A remote song's hash changes when
/// analysis rekeys it, so fall back to its stable source id + origin item id.
fn refresh_song(song: &Song) -> Song {
    if let Some(current) = SongsStore::load_by_hash(&song.file_hash, song.source_id.as_deref()) {
        return current;
    }
    if let Some(source_id) = song.source_id.as_deref()
        && let Some(item_id) = origin_item_id(&song.origin)
        && let Ok(Some(current)) = library_db::remote::load_song_by_source_item(source_id, item_id)
    {
        return current;
    }
    song.clone()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlaybackQueueEntry {
    pub id: String,
    pub song: Song,
    pub tempo: f64,
    pub key_offset: i32,
}

#[derive(Debug, Default)]
pub struct PlaybackQueue {
    entries: Mutex<VecDeque<PlaybackQueueEntry>>,
    next_id: AtomicU64,
}

impl PlaybackQueue {
    pub fn entries(&self) -> Result<Vec<PlaybackQueueEntry>, String> {
        let mut entries = self
            .entries
            .lock()
            .map_err(|_| "playback queue lock poisoned".to_string())?;
        for entry in entries.iter_mut() {
            entry.song = refresh_song(&entry.song);
        }
        Ok(entries.iter().cloned().collect())
    }

    pub fn add(
        &self,
        file_hash: &str,
        source_id: Option<&str>,
        tempo: f64,
        key_offset: i32,
        add_to_front: bool,
    ) -> Result<Vec<PlaybackQueueEntry>, String> {
        // Unanalyzed songs are allowed: the app-api command enqueues analysis and the
        // queue refreshes the song once it becomes playable.
        let song = SongsStore::load_by_hash(file_hash, source_id)
            .ok_or_else(|| "song not found".to_string())?;
        let id = self.next_id.fetch_add(1, Ordering::Relaxed).to_string();
        let mut entries = self
            .entries
            .lock()
            .map_err(|_| "playback queue lock poisoned".to_string())?;
        for entry in entries.iter_mut() {
            entry.song = refresh_song(&entry.song);
        }

        let entry = PlaybackQueueEntry {
            id,
            song,
            tempo,
            key_offset,
        };
        if add_to_front {
            entries.push_front(entry);
        } else {
            entries.push_back(entry);
        }

        Ok(entries.iter().cloned().collect())
    }

    pub fn move_entry(
        &self,
        id: &str,
        target_index: usize,
    ) -> Result<Vec<PlaybackQueueEntry>, String> {
        let mut entries = self
            .entries
            .lock()
            .map_err(|_| "playback queue lock poisoned".to_string())?;
        let source_index = entries
            .iter()
            .position(|entry| entry.id == id)
            .ok_or_else(|| "queue entry not found".to_string())?;

        if target_index >= entries.len() {
            return Err("queue position out of range".to_string());
        }

        let entry = entries
            .remove(source_index)
            .ok_or_else(|| "queue entry not found".to_string())?;
        let target_index = target_index.min(entries.len());
        entries.insert(target_index, entry);

        Ok(entries.iter().cloned().collect())
    }

    pub fn remove(&self, id: &str) -> Result<Vec<PlaybackQueueEntry>, String> {
        let mut entries = self
            .entries
            .lock()
            .map_err(|_| "playback queue lock poisoned".to_string())?;

        entries.retain(|entry| entry.id != id);

        Ok(entries.iter().cloned().collect())
    }

    pub fn clear(&self) -> Result<Vec<PlaybackQueueEntry>, String> {
        let mut entries = self
            .entries
            .lock()
            .map_err(|_| "playback queue lock poisoned".to_string())?;

        entries.clear();

        Ok(Vec::new())
    }
}
