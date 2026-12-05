//! 插件非敏感状态与元信息缓存（持久化在 `host-storage`，凭据绝不写入此处）。

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

const MAX_CACHED_ITEMS: usize = 24_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CachedKind {
    Track,
    Playlist,
    Album,
    Artist,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedItem {
    pub id: String,
    pub kind: CachedKind,
    pub title: String,
    #[serde(default)]
    pub subtitle: Option<String>,
    #[serde(default)]
    pub artist: Option<String>,
    #[serde(default)]
    pub artist_id: Option<String>,
    #[serde(default)]
    pub artist_links: Vec<(String, String)>,
    #[serde(default)]
    pub album: Option<String>,
    #[serde(default)]
    pub album_id: Option<String>,
    #[serde(default)]
    pub duration_ms: Option<u64>,
    #[serde(default)]
    pub cover_url: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountProfile {
    pub user_id: u64,
    pub nickname: String,
    #[serde(default)]
    pub avatar_url: Option<String>,
    /// 标记是否已向账号接口查询过头像，用于兼容旧缓存自动补拉一次。
    #[serde(default)]
    pub avatar_checked: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PluginCache {
    #[serde(default)]
    pub account: Option<AccountProfile>,
    #[serde(default)]
    pub qr_key: Option<String>,
    #[serde(default)]
    pub active_tab: String,
    #[serde(default)]
    pub selected_playlist_id: Option<String>,
    #[serde(default)]
    pub selected_playlist_name: Option<String>,
    #[serde(default)]
    pub last_search_query: String,
    #[serde(default)]
    pub last_search_ids: Vec<String>,
    #[serde(default)]
    pub playlist_ids: Vec<String>,
    #[serde(default)]
    pub liked_playlist_id: Option<u64>,
    #[serde(default)]
    pub recommend_playlist_ids: Vec<String>,
    #[serde(default)]
    pub playlist_track_ids: Vec<String>,
    #[serde(default)]
    pub daily_ids: Vec<String>,
    #[serde(default)]
    pub cloud_ids: Vec<String>,
    #[serde(default)]
    pub cloud_loaded: bool,
    #[serde(default)]
    pub liked_song_ids: BTreeSet<u64>,
    #[serde(default)]
    pub node_tracks: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub browsed_node: Option<String>,
    #[serde(default)]
    pub browsed_ids: Vec<String>,
    #[serde(default)]
    pub req_seq: u64,
    #[serde(default)]
    pub items: BTreeMap<String, CachedItem>,
}

impl PluginCache {
    pub fn from_bytes(bytes: &[u8]) -> Self {
        serde_json::from_slice(bytes).unwrap_or_default()
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_default()
    }

    pub fn next_seq(&mut self) -> u64 {
        self.req_seq = self.req_seq.wrapping_add(1);
        self.req_seq
    }

    pub fn put_items(&mut self, incoming: &[CachedItem]) {
        for item in incoming {
            self.items.insert(item.id.clone(), item.clone());
        }
        if self.items.len() > MAX_CACHED_ITEMS {
            let keep: BTreeSet<&str> = self
                .last_search_ids
                .iter()
                .chain(self.playlist_ids.iter())
                .chain(self.recommend_playlist_ids.iter())
                .chain(self.playlist_track_ids.iter())
                .chain(self.daily_ids.iter())
                .chain(self.cloud_ids.iter())
                .chain(self.browsed_ids.iter())
                .chain(self.node_tracks.values().flat_map(|ids| ids.iter()))
                .map(String::as_str)
                .collect();
            let remove_keys: Vec<String> = self
                .items
                .keys()
                .filter(|k| !keep.contains(k.as_str()))
                .take(self.items.len().saturating_sub(MAX_CACHED_ITEMS))
                .cloned()
                .collect();
            for key in remove_keys {
                self.items.remove(&key);
            }
        }
    }

    pub fn clear_account(&mut self) {
        self.account = None;
        self.qr_key = None;
        self.playlist_ids.clear();
        self.liked_playlist_id = None;
        self.recommend_playlist_ids.clear();
        self.playlist_track_ids.clear();
        self.selected_playlist_id = None;
        self.selected_playlist_name = None;
        self.daily_ids.clear();
        self.cloud_ids.clear();
        self.cloud_loaded = false;
        self.liked_song_ids.clear();
        self.node_tracks.clear();
        self.browsed_node = None;
        self.browsed_ids.clear();
    }
}
