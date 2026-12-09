//! 插件非敏感状态与元信息缓存（持久化在 `host-storage`，凭据绝不写入此处）。

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

const MAX_CACHED_ITEMS: usize = 24_000;
/// 宿主单个存储值上限是 4 MiB。条目缓存单独成键后留 3 MiB 预算，
/// 序列化余量足够，且超限时会主动裁剪而不是整键被宿主拒绝。
pub const ITEMS_BYTE_BUDGET: usize = 3 * 1024 * 1024;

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
    /// 曲目/歌单元数据单独存一个键。旧版本把所有内容塞进 `state_v1`，
    /// 超过 4 MiB 后宿主拒写，登录态与歌单更新会随之静默丢失。
    /// 这里跳过序列化，但保留反序列化用于一次性迁移旧缓存。
    #[serde(default, skip_serializing)]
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
            let keep = self.referenced_ids();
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

    /// 所有被列表引用（正在展示或可导航）的条目 id，裁剪时优先保留。
    fn referenced_ids(&self) -> BTreeSet<&str> {
        self.last_search_ids
            .iter()
            .chain(self.playlist_ids.iter())
            .chain(self.recommend_playlist_ids.iter())
            .chain(self.playlist_track_ids.iter())
            .chain(self.daily_ids.iter())
            .chain(self.cloud_ids.iter())
            .chain(self.browsed_ids.iter())
            .chain(self.node_tracks.values().flat_map(|ids| ids.iter()))
            .map(String::as_str)
            .collect()
    }

    /// 把条目缓存序列化在字节预算内。超出时先淘汰未被任何列表引用的条目，
    /// 再按 id 顺序继续裁剪；保证写进单个存储键的字节数不会超限而被整键拒写。
    #[must_use]
    pub fn encode_items_bounded(&self, budget: usize) -> Vec<u8> {
        let mut items = self.items.clone();
        let mut bytes = serde_json::to_vec(&items).unwrap_or_default();
        if bytes.len() <= budget {
            return bytes;
        }

        let keep = self.referenced_ids();
        let mut order: Vec<String> = items
            .keys()
            .filter(|key| !keep.contains(key.as_str()))
            .cloned()
            .collect();
        order.extend(
            items
                .keys()
                .filter(|key| keep.contains(key.as_str()))
                .cloned(),
        );

        let mut removed = 0;
        while bytes.len() > budget && removed < order.len() {
            // 先按当前平均条目大小批量删，再重算一次；避免每删一条就全量序列化。
            let average = (bytes.len() / items.len().max(1)).max(1);
            let take = (bytes.len() - budget)
                .div_ceil(average)
                .max(1)
                .min(order.len() - removed);
            for key in &order[removed..removed + take] {
                items.remove(key);
            }
            removed += take;
            bytes = serde_json::to_vec(&items).unwrap_or_default();
        }
        bytes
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

#[cfg(test)]
mod tests {
    use super::{AccountProfile, CachedItem, CachedKind, ITEMS_BYTE_BUDGET, PluginCache};

    fn item(id: &str) -> CachedItem {
        CachedItem {
            id: id.to_owned(),
            kind: CachedKind::Track,
            title: "t".repeat(64),
            subtitle: Some("sub".repeat(16)),
            artist: Some("a".repeat(32)),
            artist_id: None,
            artist_links: vec![("nm".repeat(16), "id".repeat(16))],
            album: None,
            album_id: None,
            duration_ms: Some(240_000),
            cover_url: Some("https://p1.music.126.net/cover".repeat(4)),
        }
    }

    #[test]
    fn items_are_not_serialized_into_the_small_state_key() {
        let mut cache = PluginCache::default();
        cache.account = Some(AccountProfile {
            user_id: 7,
            nickname: "listener".to_owned(),
            ..AccountProfile::default()
        });
        cache.put_items(&[item("1")]);

        let bytes = cache.to_bytes();
        assert!(
            !String::from_utf8_lossy(&bytes).contains("p1.music.126.net"),
            "曲目元数据不应再写进账号/歌单状态键"
        );
        let restored = PluginCache::from_bytes(&bytes);
        assert!(restored.account.is_some());
        assert!(restored.items.is_empty(), "状态键不再携带条目");
    }

    #[test]
    fn legacy_state_with_items_still_loads_for_one_time_migration() {
        let legacy = format!(
            r#"{{"account":null,"items":{{"1":{}}}}}"#,
            serde_json::to_string(&item("1")).expect("序列化条目")
        );
        let cache = PluginCache::from_bytes(legacy.as_bytes());
        assert_eq!(cache.items.len(), 1, "旧版单键缓存要能被读出来迁移");
    }

    #[test]
    fn oversized_item_cache_is_trimmed_to_the_byte_budget() {
        let mut cache = PluginCache::default();
        let many: Vec<CachedItem> = (0..200)
            .map(|index| item(&format!("{index:04}")))
            .collect();
        cache.put_items(&many);

        let full = serde_json::to_vec(&cache.items).expect("序列化全部条目");
        assert!(full.len() < ITEMS_BYTE_BUDGET, "测试数据应低于生产预算");
        let budget = full.len() / 2;
        let trimmed = cache.encode_items_bounded(budget);
        assert!(
            trimmed.len() <= budget,
            "裁剪后 {} 字节，超过预算 {budget}",
            trimmed.len()
        );
        let decoded: std::collections::BTreeMap<String, CachedItem> =
            serde_json::from_slice(&trimmed).expect("裁剪结果应仍是合法 JSON");
        assert!(!decoded.is_empty());
        assert!(decoded.len() < cache.items.len());

        cache.last_search_ids = vec!["0000".to_owned()];
        let trimmed = cache.encode_items_bounded(budget);
        let decoded: std::collections::BTreeMap<String, CachedItem> =
            serde_json::from_slice(&trimmed).expect("裁剪结果应仍是合法 JSON");
        assert!(
            decoded.contains_key("0000"),
            "列表里仍在展示的条目应优先保留"
        );
    }
}
