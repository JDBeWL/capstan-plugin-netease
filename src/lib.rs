//! Capstan 网易云音乐独立流媒体插件入口（WASM Component Model）。
//!
//! 控制面（WEAPI 加密、扫码登录、歌单、搜索、音质协商与歌词解析）跑在 WASM 沙箱里；
//! 数据面（HTTPS Range 拉流、断点缓存、403 短链续签、FLAC 解码与独占输出）全部交由 Capstan 宿主原生完成。

pub mod client;
pub mod crypto;
pub mod state;

#[cfg(target_arch = "wasm32")]
mod wasm_plugin {
    wit_bindgen::generate!({
        path: "wit/capstan-plugin.wit",
        world: "plugin",
    });

    use crate::client::{HttpResp, HttpTransport, NeteaseClient, QrPollOutcome, REFERER};
    use crate::state::{CachedItem, CachedKind, ITEMS_BYTE_BUDGET, PluginCache};

    use capstan::plugin::types::{ErrorCode, HttpStream, MediaKind};
    use capstan::plugin::{host_http, host_log, host_secrets, host_settings, host_storage};
    use exports::capstan::plugin::media_source::{
        self, MediaItem, Page, PluginError, QualityPreference, StreamSpec,
    };
    use exports::capstan::plugin::{
        audio_decoder, dsp, events, lyrics_provider, metadata_provider, ui_contribution,
    };

    const STATE_KEY: &str = "state_v1";
    /// 曲目/歌单元数据单独成键。宿主单值上限 4 MiB，和账号/歌单混在一个键里
    /// 时，条目增长到约一万首就会让整个键被拒写，登录态与喜欢状态随之丢失。
    const ITEMS_KEY: &str = "items_v1";
    const SECRET_MUSIC_U: &str = "music_u";
    const SECRET_CSRF: &str = "csrf";

    struct HostHttpTransport;

    impl HttpTransport for HostHttpTransport {
        fn post_form(
            &self,
            url: &str,
            headers: Vec<(String, String)>,
            body: Vec<u8>,
        ) -> Result<HttpResp, String> {
            let resp = host_http::fetch("POST", url, &headers, Some(&body))?;
            Ok(HttpResp {
                status: resp.status,
                headers: resp.headers,
                body: resp.body,
            })
        }
    }

    fn load_cache() -> PluginCache {
        let mut cache = match host_storage::read(STATE_KEY) {
            Ok(Some(bytes)) => PluginCache::from_bytes(&bytes),
            _ => PluginCache::default(),
        };
        // 旧版把所有内容写在 `state_v1`：读不到 `items_v1` 时保留迁移出的条目，
        // 下一次保存会自动把它们拆到新键里。
        match host_storage::read(ITEMS_KEY) {
            Ok(Some(bytes)) => {
                match serde_json::from_slice::<std::collections::BTreeMap<String, CachedItem>>(
                    &bytes,
                ) {
                    Ok(items) => cache.items = items,
                    Err(error) => {
                        host_log::log("warn", &format!("曲目缓存损坏，已忽略：{error}"));
                    }
                }
            }
            Ok(None) => {}
            Err(error) => host_log::log("warn", &format!("读取曲目缓存失败：{error}")),
        }
        cache
    }

    fn save_cache(cache: &PluginCache) {
        // 两块状态分开写：即使条目缓存被裁剪或写入失败，账号、歌单与红心集也不受影响。
        if let Err(error) = host_storage::write(STATE_KEY, &cache.to_bytes()) {
            host_log::log("warn", &format!("保存插件状态失败：{error}"));
        }
        let items = cache.encode_items_bounded(ITEMS_BYTE_BUDGET);
        if let Err(error) = host_storage::write(ITEMS_KEY, &items) {
            host_log::log("warn", &format!("保存曲目缓存失败：{error}"));
        }
    }

    fn read_secret(key: &str) -> Option<String> {
        host_secrets::get(key)
            .ok()
            .flatten()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    }

    fn setting_bool(key: &str, default: bool) -> bool {
        match host_settings::get(key).as_deref() {
            Some("true" | "1") => true,
            Some("false" | "0") => false,
            _ => default,
        }
    }

    fn setting_usize(key: &str, default: usize) -> usize {
        host_settings::get(key)
            .and_then(|raw| raw.trim().parse::<usize>().ok())
            .unwrap_or(default)
    }

    fn current_client(cache: &mut PluginCache) -> NeteaseClient<'static, HostHttpTransport> {
        static TRANSPORT: HostHttpTransport = HostHttpTransport;
        let seed = cache.next_seq();
        NeteaseClient::new(
            &TRANSPORT,
            read_secret(SECRET_MUSIC_U),
            read_secret(SECRET_CSRF),
            seed,
        )
    }

    fn plugin_err(code: ErrorCode, message: impl Into<String>) -> PluginError {
        PluginError {
            code,
            message: message.into(),
            retry_after_ms: None,
        }
    }

    fn cached_to_wit(
        item: &CachedItem,
        liked_ids: Option<&std::collections::BTreeSet<u64>>,
    ) -> MediaItem {
        let kind = match item.kind {
            CachedKind::Track => MediaKind::Track,
            CachedKind::Playlist => MediaKind::Playlist,
            CachedKind::Album => MediaKind::Album,
            CachedKind::Artist => MediaKind::Artist,
        };
        let mut extra = match (item.kind, liked_ids) {
            (CachedKind::Track, Some(ids)) => {
                let liked = item
                    .id
                    .strip_prefix("song:")
                    .and_then(|raw| raw.parse::<u64>().ok())
                    .is_some_and(|num| ids.contains(&num));
                vec![(
                    "liked".to_owned(),
                    if liked { "true" } else { "false" }.to_owned(),
                )]
            }
            _ => Vec::new(),
        };
        if let Some(album_id) = &item.album_id {
            extra.push(("album_id".to_owned(), album_id.clone()));
        }
        if let Some(artist_id) = &item.artist_id {
            extra.push(("artist_id".to_owned(), artist_id.clone()));
        }
        if !item.artist_links.is_empty()
            && let Ok(raw) = serde_json::to_string(&item.artist_links)
        {
            extra.push(("artist_links".to_owned(), raw));
        }
        MediaItem {
            id: item.id.clone(),
            kind,
            title: item.title.clone(),
            subtitle: item.subtitle.clone(),
            artist: item.artist.clone(),
            album: item.album.clone(),
            duration_ms: item.duration_ms,
            cover_url: item.cover_url.clone(),
            track_no: None,
            disc_no: None,
            year: None,
            format_hint: None,
            bitrate_kbps: None,
            is_live: false,
            extra,
        }
    }

    fn block(kind: ui_contribution::BlockKind, text: impl Into<String>) -> ui_contribution::Block {
        ui_contribution::Block {
            kind,
            text: text.into(),
            item_ids: Vec::new(),
            actions: Vec::new(),
            image_bytes: None,
            poll_interval_ms: None,
        }
    }

    fn button_block(
        label: impl Into<String>,
        action_id: impl Into<String>,
        primary: bool,
    ) -> ui_contribution::Block {
        let label = label.into();
        ui_contribution::Block {
            kind: ui_contribution::BlockKind::Button,
            text: label.clone(),
            item_ids: Vec::new(),
            actions: vec![ui_contribution::Action {
                id: action_id.into(),
                label,
                primary,
            }],
            image_bytes: None,
            poll_interval_ms: None,
        }
    }

    fn playlist_action(label: &str) -> Vec<ui_contribution::Action> {
        vec![ui_contribution::Action {
            id: "open_playlist".to_owned(),
            label: label.to_owned(),
            primary: false,
        }]
    }

    fn ensure_account(cache: &mut PluginCache) {
        if read_secret(SECRET_MUSIC_U).is_none() {
            if cache.account.is_some() {
                cache.clear_account();
            }
            return;
        }
        if cache
            .account
            .as_ref()
            .is_none_or(|account| !account.avatar_checked)
        {
            let client = current_client(cache);
            if let Ok(Some(profile)) = client.account_profile() {
                cache.account = Some(profile);
            }
        }
        if let Some(uid) = cache.account.as_ref().map(|a| a.user_id)
            && cache.liked_song_ids.is_empty()
        {
            let client = current_client(cache);
            match client.user_liked_ids(uid) {
                Ok(ids) => {
                    cache.liked_song_ids = ids.into_iter().collect();
                }
                Err(error) => {
                    host_log::log("warn", &format!("拉取网易云红心曲目列表失败：{error}"));
                }
            }
        }
    }

    fn ensure_daily_and_playlists(cache: &mut PluginCache, user_id: u64) {
        if cache.daily_ids.is_empty() {
            let client = current_client(cache);
            if let Ok(daily) = client.daily_recommend_songs() {
                cache.daily_ids = daily.iter().map(|s| s.id.clone()).collect();
                cache.put_items(&daily);
            }
        }
        if cache.playlist_ids.is_empty() || cache.liked_playlist_id.is_none() {
            let client = current_client(cache);
            if let Ok((playlists, liked_id)) = client.user_playlists_with_liked(user_id) {
                cache.playlist_ids = playlists.iter().map(|p| p.id.clone()).collect();
                if liked_id.is_some() {
                    cache.liked_playlist_id = liked_id;
                }
                cache.put_items(&playlists);
            }
        }
        ensure_daily_virtual_card(cache);
        sync_cached_playlist_counts(cache);
        sync_liked_playlist_metadata(cache, None);
    }

    fn ensure_cloud_songs(cache: &mut PluginCache) {
        if cache.account.is_none() || cache.cloud_loaded {
            ensure_cloud_virtual_card(cache);
            return;
        }
        let client = current_client(cache);
        match client.user_cloud_songs() {
            Ok(songs) => {
                cache.cloud_ids = songs.iter().map(|s| s.id.clone()).collect();
                cache.cloud_loaded = true;
                cache.put_items(&songs);
            }
            Err(error) => {
                host_log::log("warn", &format!("拉取网易云音乐云盘失败：{error}"));
            }
        }
        ensure_cloud_virtual_card(cache);
    }

    fn ensure_cloud_virtual_card(cache: &mut PluginCache) {
        let cover = cache
            .cloud_ids
            .iter()
            .filter_map(|id| cache.items.get(id))
            .find_map(|item| item.cover_url.clone());
        let subtitle = if cache.cloud_ids.is_empty() {
            "你上传到网易云盘的曲目".to_owned()
        } else {
            format!("{} 首云盘曲目", cache.cloud_ids.len())
        };
        cache.items.insert(
            "cloud".to_owned(),
            CachedItem {
                id: "cloud".to_owned(),
                kind: CachedKind::Playlist,
                title: "我的音乐云盘".to_owned(),
                subtitle: Some(subtitle),
                artist: None,
                artist_id: None,
                artist_links: Vec::new(),
                album: None,
                album_id: None,
                duration_ms: None,
                cover_url: cover,
            },
        );
    }

    /// 用已缓存的歌单曲目列表长度校正歌单卡片的曲目计数，避免外层卡片与详情页数字不一致。
    fn sync_cached_playlist_counts(cache: &mut PluginCache) {
        let updates: Vec<(String, usize)> = cache
            .node_tracks
            .iter()
            .filter(|(node_id, ids)| node_id.starts_with("pl:") && !ids.is_empty())
            .map(|(node_id, ids)| (node_id.clone(), ids.len()))
            .collect();
        for (node_id, count) in updates {
            if let Some(entry) = cache.items.get_mut(&node_id) {
                entry.subtitle = Some(format!("{count} 首"));
            }
        }
    }

    /// 同步「我喜欢的音乐」歌单的实时曲目数与最新红心曲目封面。
    fn sync_liked_playlist_metadata(cache: &mut PluginCache, preferred_song_id: Option<&str>) {
        let Some(pid) = cache.liked_playlist_id else {
            return;
        };
        let pl_key = format!("pl:{pid}");
        let count = cache
            .node_tracks
            .get(&pl_key)
            .map(Vec::len)
            .filter(|&len| len > 0)
            .unwrap_or(cache.liked_song_ids.len());
        let latest_cover = preferred_song_id
            .and_then(|id| cache.items.get(id))
            .and_then(|item| item.cover_url.clone())
            .or_else(|| {
                cache.node_tracks.get(&pl_key).and_then(|ids| {
                    ids.iter()
                        .filter_map(|id| cache.items.get(id))
                        .find_map(|item| item.cover_url.clone())
                })
            });
        if let Some(entry) = cache.items.get_mut(&pl_key) {
            if count > 0 {
                entry.subtitle = Some(format!("{count} 首"));
            }
            if let Some(cover) = latest_cover {
                entry.cover_url = Some(cover);
            }
        }
    }

    fn ensure_daily_virtual_card(cache: &mut PluginCache) {
        let daily_cover = cache
            .daily_ids
            .first()
            .and_then(|id| cache.items.get(id))
            .and_then(|item| item.cover_url.clone());
        let subtitle = if cache.daily_ids.is_empty() {
            "根据你的听歌喜好每日更新".to_owned()
        } else {
            format!("今日精选 {} 首 · 每日更新", cache.daily_ids.len())
        };
        cache.items.insert(
            "daily".to_owned(),
            CachedItem {
                id: "daily".to_owned(),
                kind: CachedKind::Playlist,
                title: "每日推荐".to_owned(),
                subtitle: Some(subtitle),
                artist: None,
                artist_id: None,
                artist_links: Vec::new(),
                album: None,
                album_id: None,
                duration_ms: None,
                cover_url: daily_cover,
            },
        );
    }

    fn ensure_featured_virtual_card(cache: &mut PluginCache) -> bool {
        let featured_song = cache
            .daily_ids
            .get(1)
            .or_else(|| cache.daily_ids.first())
            .and_then(|id| cache.items.get(id))
            .cloned();
        let Some(song) = featured_song else {
            return false;
        };
        let featured_title = format!("今天从《{}》听起", song.title);
        let featured_sub = song
            .artist
            .clone()
            .map(|a| format!("{a} · 每日精选"))
            .unwrap_or_else(|| "为你挑选的今日开场曲".to_owned());
        cache.items.insert(
            "featured".to_owned(),
            CachedItem {
                id: "featured".to_owned(),
                kind: CachedKind::Playlist,
                title: featured_title,
                subtitle: Some(featured_sub),
                artist: None,
                artist_id: None,
                artist_links: Vec::new(),
                album: None,
                album_id: None,
                duration_ms: None,
                cover_url: song.cover_url,
            },
        );
        true
    }

    fn render_home(cache: &mut PluginCache) -> Result<Vec<ui_contribution::Block>, String> {
        ensure_account(cache);
        let mut blocks = Vec::new();

        let show_hero = setting_bool("show_hero", true);
        let show_quick = setting_bool("show_quick_playlists", true);
        let show_cloud = setting_bool("show_cloud", true);
        let show_recommended = setting_bool("show_recommended", true);
        let show_my_playlists = setting_bool("show_my_playlists", true);
        let recommend_limit = setting_usize("recommend_limit", 12).clamp(6, 24);

        if cache.account.is_none() {
            blocks.push(block(
                ui_contribution::BlockKind::Banner,
                "warning:尚未登录网易云账号，当前可浏览公开推荐歌单并使用顶栏搜索试听；前往插件中心扫码登录可同步每日推荐、个人歌单、云盘与无损音质。",
            ));
            blocks.push(button_block(
                "前往插件中心登录",
                "open_plugin_settings",
                true,
            ));
        }

        if let Some(account) = cache.account.clone() {
            ensure_daily_and_playlists(cache, account.user_id);
            if show_cloud {
                ensure_cloud_songs(cache);
            }

            if show_hero {
                let mut hero_ids = vec!["daily".to_owned()];
                if ensure_featured_virtual_card(cache) {
                    hero_ids.push("featured".to_owned());
                }
                blocks.push(ui_contribution::Block {
                    kind: ui_contribution::BlockKind::HeroRow,
                    text: String::new(),
                    item_ids: hero_ids,
                    actions: playlist_action("查看歌单"),
                    image_bytes: None,
                    poll_interval_ms: None,
                });
            }

            let mut quick_ids: Vec<String> = if show_quick {
                cache.playlist_ids.iter().take(3).cloned().collect()
            } else {
                Vec::new()
            };
            if show_cloud && !cache.cloud_ids.is_empty() {
                if quick_ids.len() >= 3 {
                    quick_ids.insert(1, "cloud".to_owned());
                } else {
                    quick_ids.push("cloud".to_owned());
                }
            }
            if !quick_ids.is_empty() {
                blocks.push(ui_contribution::Block {
                    kind: ui_contribution::BlockKind::QuickGrid,
                    text: String::new(),
                    item_ids: quick_ids,
                    actions: playlist_action("打开歌单"),
                    image_bytes: None,
                    poll_interval_ms: None,
                });
            }
        }

        if show_recommended {
            if cache.recommend_playlist_ids.len() < recommend_limit {
                let client = current_client(cache);
                if let Ok(rec) = client.recommended_playlists(recommend_limit as u32) {
                    cache.recommend_playlist_ids = rec.iter().map(|p| p.id.clone()).collect();
                    cache.put_items(&rec);
                }
            }
            if !cache.recommend_playlist_ids.is_empty() {
                blocks.push(ui_contribution::Block {
                    kind: ui_contribution::BlockKind::Shelf,
                    text: "推荐歌单".to_owned(),
                    item_ids: cache
                        .recommend_playlist_ids
                        .iter()
                        .take(recommend_limit)
                        .cloned()
                        .collect(),
                    actions: playlist_action("打开歌单"),
                    image_bytes: None,
                    poll_interval_ms: None,
                });
            }
        }

        if cache.account.is_some() && show_my_playlists && cache.playlist_ids.len() > 3 {
            blocks.push(ui_contribution::Block {
                kind: ui_contribution::BlockKind::Shelf,
                text: "我的歌单".to_owned(),
                item_ids: cache
                    .playlist_ids
                    .iter()
                    .skip(3)
                    .take(12)
                    .cloned()
                    .collect(),
                actions: playlist_action("打开歌单"),
                image_bytes: None,
                poll_interval_ms: None,
            });
        }

        if blocks.is_empty() {
            blocks.push(block(
                ui_contribution::BlockKind::Banner,
                "当前首页所有栏目已在客制化配置中隐藏，可前往插件中心按需开启。",
            ));
            blocks.push(button_block("打开首页客制化", "open_plugin_settings", true));
        }

        save_cache(cache);
        Ok(blocks)
    }

    fn render_library(cache: &mut PluginCache) -> Result<Vec<ui_contribution::Block>, String> {
        ensure_account(cache);
        let mut blocks = Vec::new();

        let Some(account) = cache.account.clone() else {
            blocks.push(block(
                ui_contribution::BlockKind::Banner,
                "登录网易云账号后，可在此浏览「我喜欢的音乐」、每日推荐与全部自建和收藏歌单。",
            ));
            blocks.push(button_block(
                "前往插件中心扫码登录",
                "open_plugin_settings",
                true,
            ));
            save_cache(cache);
            return Ok(blocks);
        };

        ensure_daily_and_playlists(cache, account.user_id);
        ensure_cloud_songs(cache);

        let mut hero_ids = Vec::new();
        if let Some(first_playlist) = cache.playlist_ids.first().cloned() {
            hero_ids.push(first_playlist);
        }
        hero_ids.push("daily".to_owned());
        blocks.push(ui_contribution::Block {
            kind: ui_contribution::BlockKind::HeroRow,
            text: String::new(),
            item_ids: hero_ids,
            actions: playlist_action("打开歌单"),
            image_bytes: None,
            poll_interval_ms: None,
        });

        if !cache.cloud_ids.is_empty() {
            blocks.push(ui_contribution::Block {
                kind: ui_contribution::BlockKind::QuickGrid,
                text: String::new(),
                item_ids: vec!["cloud".to_owned()],
                actions: playlist_action("打开歌单"),
                image_bytes: None,
                poll_interval_ms: None,
            });
        }

        if !cache.playlist_ids.is_empty() {
            blocks.push(block(
                ui_contribution::BlockKind::Heading,
                format!("全部歌单 · {}", cache.playlist_ids.len()),
            ));
            blocks.push(ui_contribution::Block {
                kind: ui_contribution::BlockKind::CardGrid,
                text: String::new(),
                item_ids: cache.playlist_ids.clone(),
                actions: playlist_action("打开歌单"),
                image_bytes: None,
                poll_interval_ms: None,
            });
        } else {
            blocks.push(block(
                ui_contribution::BlockKind::Paragraph,
                "暂未读取到个人歌单，请稍后刷新重试。",
            ));
        }

        save_cache(cache);
        Ok(blocks)
    }

    fn render_account(cache: &mut PluginCache) -> Result<Vec<ui_contribution::Block>, String> {
        ensure_account(cache);
        let mut blocks = Vec::new();

        if let Some(account) = &cache.account {
            cache.qr_key = None;
            save_cache(cache);
            blocks.push(block(
                ui_contribution::BlockKind::Banner,
                format!("success:已登录网易云账号：{}", account.nickname),
            ));
            blocks.push(button_block("退出登录", "logout", false));
            return Ok(blocks);
        }

        // 若已有扫码 unikey，先轮询一次 PC 客户端登录状态
        if let Some(key) = cache.qr_key.clone() {
            let client = current_client(cache);
            match client.qr_check(&key) {
                Ok(QrPollOutcome::Waiting) => {
                    blocks.push(ui_contribution::Block {
                        kind: ui_contribution::BlockKind::QrCode,
                        text: format!(
                            "https://music.163.com/login?codekey={key}\n请使用手机网易云音乐扫码（PC 端登录）"
                        ),
                        item_ids: Vec::new(),
                        actions: Vec::new(),
                        image_bytes: None,
                        poll_interval_ms: Some(2500),
                    });
                    blocks.push(button_block("重新生成二维码", "refresh_qr", false));
                    save_cache(cache);
                    return Ok(blocks);
                }
                Ok(QrPollOutcome::Scanned { nickname }) => {
                    let who = nickname.unwrap_or_else(|| "网易云用户".to_owned());
                    blocks.push(block(
                        ui_contribution::BlockKind::Banner,
                        format!("已扫码（{who}），请在手机 App 中点击「确认登录」…"),
                    ));
                    blocks.push(ui_contribution::Block {
                        kind: ui_contribution::BlockKind::QrCode,
                        text: format!(
                            "https://music.163.com/login?codekey={key}\n等待手机确认登录（{who}）"
                        ),
                        item_ids: Vec::new(),
                        actions: Vec::new(),
                        image_bytes: None,
                        poll_interval_ms: Some(2000),
                    });
                    save_cache(cache);
                    return Ok(blocks);
                }
                Ok(QrPollOutcome::Authorized { music_u, csrf }) => {
                    host_secrets::set(SECRET_MUSIC_U, &music_u)?;
                    if let Some(csrf) = csrf {
                        let _ = host_secrets::set(SECRET_CSRF, &csrf);
                    }
                    cache.qr_key = None;
                    let client = current_client(cache);
                    cache.account = client.account_profile().ok().flatten();
                    host_log::log("info", "网易云 PC 端扫码登录成功，凭据已写入系统凭据库");
                    save_cache(cache);
                    let name = cache
                        .account
                        .as_ref()
                        .map_or("网易云用户", |a| a.nickname.as_str());
                    blocks.push(block(
                        ui_contribution::BlockKind::Banner,
                        format!("success:已登录网易云账号：{name}"),
                    ));
                    blocks.push(button_block("退出登录", "logout", false));
                    return Ok(blocks);
                }
                Ok(QrPollOutcome::Expired) => {
                    cache.qr_key = None;
                    save_cache(cache);
                    blocks.push(block(
                        ui_contribution::BlockKind::Banner,
                        "warning:二维码已过期，请点击下方按钮重新生成。",
                    ));
                    blocks.push(button_block("重新生成二维码", "refresh_qr", true));
                    return Ok(blocks);
                }
                Err(error) => {
                    blocks.push(block(
                        ui_contribution::BlockKind::Banner,
                        format!("error:检查扫码状态失败：{error}"),
                    ));
                    blocks.push(button_block("重新生成二维码", "refresh_qr", true));
                    save_cache(cache);
                    return Ok(blocks);
                }
            }
        }

        // 首次打开账号区：生成 PC 客户端扫码二维码
        let client = current_client(cache);
        match client.qr_create_key() {
            Ok(key) => {
                cache.qr_key = Some(key.clone());
                save_cache(cache);
                blocks.push(ui_contribution::Block {
                    kind: ui_contribution::BlockKind::QrCode,
                    text: format!(
                        "https://music.163.com/login?codekey={key}\n请使用手机网易云音乐扫码（PC 端登录）"
                    ),
                    item_ids: Vec::new(),
                    actions: Vec::new(),
                    image_bytes: None,
                    poll_interval_ms: Some(2500),
                });
                blocks.push(button_block("重新生成二维码", "refresh_qr", false));
                Ok(blocks)
            }
            Err(error) => {
                blocks.push(block(
                    ui_contribution::BlockKind::Banner,
                    format!("error:获取网易云二维码失败：{error}"),
                ));
                blocks.push(button_block("重试获取二维码", "refresh_qr", true));
                Ok(blocks)
            }
        }
    }

    pub struct NeteasePlugin;

    impl media_source::Guest for NeteasePlugin {
        fn list_roots() -> Result<Vec<MediaItem>, PluginError> {
            let mut cache = load_cache();
            ensure_account(&mut cache);
            let Some(account) = cache.account.clone() else {
                save_cache(&cache);
                return Ok(Vec::new());
            };
            ensure_daily_and_playlists(&mut cache, account.user_id);
            ensure_cloud_songs(&mut cache);
            save_cache(&cache);

            let liked_ref = cache.account.as_ref().map(|_| &cache.liked_song_ids);
            let mut roots = Vec::with_capacity(cache.playlist_ids.len() + 2);
            if let Some(daily) = cache.items.get("daily") {
                roots.push(cached_to_wit(daily, liked_ref));
            }
            if !cache.cloud_ids.is_empty()
                && let Some(cloud) = cache.items.get("cloud")
            {
                roots.push(cached_to_wit(cloud, liked_ref));
            }
            for id in &cache.playlist_ids {
                if let Some(item) = cache.items.get(id) {
                    roots.push(cached_to_wit(item, liked_ref));
                }
            }
            Ok(roots)
        }

        fn browse(
            node_id: String,
            cursor: Option<String>,
            limit: u32,
        ) -> Result<Page, PluginError> {
            let mut cache = load_cache();
            ensure_account(&mut cache);
            let offset: usize = cursor
                .as_deref()
                .and_then(|c| c.parse::<usize>().ok())
                .unwrap_or(0);

            if cursor.is_none() || cache.browsed_node.as_deref() != Some(node_id.as_str()) {
                let ids: Vec<String> = match node_id.as_str() {
                    "daily" | "featured" => {
                        let mut ids = cache.daily_ids.clone();
                        let valid =
                            !ids.is_empty() && ids.iter().all(|id| cache.items.contains_key(id));
                        if !valid {
                            let client = current_client(&mut cache);
                            let items = client
                                .daily_recommend_songs()
                                .map_err(|msg| plugin_err(ErrorCode::Unavailable, msg))?;
                            ids = items.iter().map(|s| s.id.clone()).collect();
                            cache.daily_ids.clone_from(&ids);
                            cache.put_items(&items);
                            ensure_daily_virtual_card(&mut cache);
                        }
                        if node_id == "featured" && ids.len() > 1 {
                            ids.rotate_left(1);
                        }
                        ids
                    }
                    "cloud" => {
                        let valid = cache.cloud_loaded
                            && cache
                                .cloud_ids
                                .iter()
                                .all(|id| cache.items.contains_key(id));
                        if !valid {
                            let client = current_client(&mut cache);
                            let items = client
                                .user_cloud_songs()
                                .map_err(|msg| plugin_err(ErrorCode::Unavailable, msg))?;
                            cache.cloud_ids = items.iter().map(|s| s.id.clone()).collect();
                            cache.cloud_loaded = true;
                            cache.put_items(&items);
                            ensure_cloud_virtual_card(&mut cache);
                        }
                        cache.cloud_ids.clone()
                    }
                    node if node.starts_with("alb:") => {
                        if let Some(cached) = cache.node_tracks.get(node).filter(|list| {
                            !list.is_empty() && list.iter().all(|id| cache.items.contains_key(id))
                        }) {
                            cached.clone()
                        } else {
                            let client = current_client(&mut cache);
                            let (meta, items) = client
                                .album_detail(node)
                                .map_err(|msg| plugin_err(ErrorCode::Unavailable, msg))?;
                            if let Some(meta) = meta {
                                cache.items.insert(meta.id.clone(), meta);
                            }
                            let ids: Vec<String> = items.iter().map(|s| s.id.clone()).collect();
                            cache.node_tracks.insert(node_id.clone(), ids.clone());
                            cache.put_items(&items);
                            ids
                        }
                    }
                    node if node.starts_with("art:") => {
                        if let Some(cached) = cache.node_tracks.get(node).filter(|list| {
                            !list.is_empty() && list.iter().all(|id| cache.items.contains_key(id))
                        }) {
                            cached.clone()
                        } else {
                            let client = current_client(&mut cache);
                            let (meta, items) = client
                                .artist_detail(node)
                                .map_err(|msg| plugin_err(ErrorCode::Unavailable, msg))?;
                            if let Some(meta) = meta {
                                cache.items.insert(meta.id.clone(), meta);
                            }
                            let ids: Vec<String> = items.iter().map(|s| s.id.clone()).collect();
                            cache.node_tracks.insert(node_id.clone(), ids.clone());
                            cache.put_items(&items);
                            ids
                        }
                    }
                    _ => {
                        if let Some(cached) = cache.node_tracks.get(&node_id).filter(|list| {
                            !list.is_empty() && list.iter().all(|id| cache.items.contains_key(id))
                        }) {
                            cached.clone()
                        } else {
                            let client = current_client(&mut cache);
                            let (items, is_liked_playlist) = client
                                .playlist_tracks_with_meta(&node_id)
                                .map_err(|msg| plugin_err(ErrorCode::Unavailable, msg))?;
                            let ids: Vec<String> = items.iter().map(|s| s.id.clone()).collect();
                            cache.node_tracks.insert(node_id.clone(), ids.clone());
                            cache.put_items(&items);
                            if let Some(entry) = cache.items.get_mut(&node_id) {
                                entry.subtitle = Some(format!("{} 首", items.len()));
                            }
                            if is_liked_playlist {
                                if let Ok(pid) = node_id
                                    .strip_prefix("pl:")
                                    .unwrap_or(&node_id)
                                    .parse::<u64>()
                                {
                                    cache.liked_playlist_id = Some(pid);
                                }
                                for item in &items {
                                    if let Some(num) = item
                                        .id
                                        .strip_prefix("song:")
                                        .and_then(|raw| raw.parse::<u64>().ok())
                                    {
                                        cache.liked_song_ids.insert(num);
                                    }
                                }
                                sync_liked_playlist_metadata(&mut cache, None);
                            }
                            ids
                        }
                    }
                };
                cache.browsed_node = Some(node_id);
                cache.browsed_ids = ids;
            }

            let total = cache.browsed_ids.len();
            let start = offset.min(total);
            let count = if limit == 0 {
                total.saturating_sub(start)
            } else {
                (limit as usize).min(total.saturating_sub(start))
            };
            let end = start + count;
            let liked_ref = cache.account.as_ref().map(|_| &cache.liked_song_ids);
            let items: Vec<MediaItem> = cache.browsed_ids[start..end]
                .iter()
                .filter_map(|id| cache.items.get(id))
                .map(|item| cached_to_wit(item, liked_ref))
                .collect();
            let next_cursor = (end < total).then(|| end.to_string());
            save_cache(&cache);
            Ok(Page { items, next_cursor })
        }

        fn search(
            query: String,
            scope: String,
            _cursor: Option<String>,
            limit: u32,
        ) -> Result<Page, PluginError> {
            let mut cache = load_cache();
            ensure_account(&mut cache);
            let combined: Vec<CachedItem> = match scope.trim().to_ascii_lowercase().as_str() {
                "artist" | "artists" => {
                    let client = current_client(&mut cache);
                    client
                        .search_artists(&query, limit)
                        .map_err(|msg| plugin_err(ErrorCode::Unavailable, msg))?
                }
                "album" | "albums" => {
                    let client = current_client(&mut cache);
                    client
                        .search_albums(&query, limit)
                        .map_err(|msg| plugin_err(ErrorCode::Unavailable, msg))?
                }
                "playlist" | "playlists" => {
                    let client = current_client(&mut cache);
                    client
                        .search_playlists(&query, limit)
                        .map_err(|msg| plugin_err(ErrorCode::Unavailable, msg))?
                }
                "track" | "tracks" | "song" | "songs" => {
                    let client = current_client(&mut cache);
                    client
                        .search_songs(&query, limit)
                        .map_err(|msg| plugin_err(ErrorCode::Unavailable, msg))?
                }
                _ => {
                    let group_limit = limit.clamp(4, 8);
                    let songs_res = {
                        let client = current_client(&mut cache);
                        client.search_songs(&query, limit)
                    };
                    let artists = {
                        let client = current_client(&mut cache);
                        client
                            .search_artists(&query, group_limit)
                            .unwrap_or_default()
                    };
                    let albums = {
                        let client = current_client(&mut cache);
                        client
                            .search_albums(&query, group_limit)
                            .unwrap_or_default()
                    };
                    let playlists = {
                        let client = current_client(&mut cache);
                        client
                            .search_playlists(&query, group_limit)
                            .unwrap_or_default()
                    };
                    let songs = match songs_res {
                        Ok(list) => list,
                        Err(msg)
                            if artists.is_empty() && albums.is_empty() && playlists.is_empty() =>
                        {
                            return Err(plugin_err(ErrorCode::Unavailable, msg));
                        }
                        Err(_) => Vec::new(),
                    };
                    let mut all = Vec::with_capacity(
                        artists.len() + albums.len() + playlists.len() + songs.len(),
                    );
                    all.extend(artists);
                    all.extend(albums);
                    all.extend(playlists);
                    all.extend(songs);
                    all
                }
            };
            cache.put_items(&combined);
            save_cache(&cache);
            let liked_ref = cache.account.as_ref().map(|_| &cache.liked_song_ids);
            Ok(Page {
                items: combined
                    .iter()
                    .map(|item| cached_to_wit(item, liked_ref))
                    .collect(),
                next_cursor: None,
            })
        }

        fn get_track(item_id: String) -> Result<Option<MediaItem>, PluginError> {
            let mut cache = load_cache();
            let needs_hydrate = item_id.starts_with("song:")
                && cache.items.get(&item_id).is_none_or(|entry| {
                    entry.kind == CachedKind::Track
                        && entry.album_id.is_none()
                        && entry.artist_links.is_empty()
                });
            if needs_hydrate {
                let client = current_client(&mut cache);
                if let Ok(Some(fresh)) = client.song_detail(&item_id) {
                    cache.items.insert(fresh.id.clone(), fresh);
                    save_cache(&cache);
                }
            }
            let liked_ref = cache.account.as_ref().map(|_| &cache.liked_song_ids);
            Ok(cache
                .items
                .get(&item_id)
                .map(|item| cached_to_wit(item, liked_ref)))
        }

        fn get_collection(collection_id: String) -> Result<Option<MediaItem>, PluginError> {
            let mut cache = load_cache();
            if collection_id == "daily" && !cache.items.contains_key("daily") {
                ensure_daily_virtual_card(&mut cache);
                save_cache(&cache);
            } else if collection_id == "featured" && !cache.items.contains_key("featured") {
                ensure_featured_virtual_card(&mut cache);
                save_cache(&cache);
            } else if collection_id == "cloud" && !cache.items.contains_key("cloud") {
                ensure_cloud_virtual_card(&mut cache);
                save_cache(&cache);
            }
            let liked_ref = cache.account.as_ref().map(|_| &cache.liked_song_ids);
            Ok(cache
                .items
                .get(&collection_id)
                .map(|item| cached_to_wit(item, liked_ref)))
        }

        fn get_album(album_id: String) -> Result<Option<MediaItem>, PluginError> {
            let mut cache = load_cache();
            if !cache.items.contains_key(&album_id) && album_id.starts_with("alb:") {
                let client = current_client(&mut cache);
                if let Ok((Some(meta), songs)) = client.album_detail(&album_id) {
                    cache.items.insert(meta.id.clone(), meta);
                    cache.put_items(&songs);
                    save_cache(&cache);
                }
            }
            let liked_ref = cache.account.as_ref().map(|_| &cache.liked_song_ids);
            Ok(cache
                .items
                .get(&album_id)
                .map(|item| cached_to_wit(item, liked_ref)))
        }

        fn get_artist(artist_id: String) -> Result<Option<MediaItem>, PluginError> {
            let mut cache = load_cache();
            if !cache.items.contains_key(&artist_id) && artist_id.starts_with("art:") {
                let client = current_client(&mut cache);
                if let Ok((Some(meta), songs)) = client.artist_detail(&artist_id) {
                    cache.items.insert(meta.id.clone(), meta);
                    cache.put_items(&songs);
                    save_cache(&cache);
                }
            }
            let liked_ref = cache.account.as_ref().map(|_| &cache.liked_song_ids);
            Ok(cache
                .items
                .get(&artist_id)
                .map(|item| cached_to_wit(item, liked_ref)))
        }

        fn resolve_stream(
            item_id: String,
            quality: QualityPreference,
        ) -> Result<StreamSpec, PluginError> {
            let mut cache = load_cache();
            let preferred = host_settings::get("quality").unwrap_or_else(|| {
                if quality.prefer_lossless {
                    "lossless".to_owned()
                } else {
                    "exhigh".to_owned()
                }
            });
            let client = current_client(&mut cache);
            let resolved = client
                .resolve_song_url(&item_id, &preferred)
                .map_err(|msg| plugin_err(ErrorCode::Unavailable, msg))?;
            save_cache(&cache);
            Ok(StreamSpec::Http(HttpStream {
                url: resolved.url,
                headers: vec![("referer".to_owned(), REFERER.to_owned())],
                format_hint: resolved.format_hint,
                bitrate_kbps: resolved.bitrate_kbps,
                duration_ms: resolved.duration_ms,
                seekable: true,
                is_live: false,
                expires_at_unix: None,
            }))
        }

        fn read_stream(_handle: u64, _max_bytes: u32) -> Result<Vec<u8>, PluginError> {
            Err(plugin_err(
                ErrorCode::InvalidRequest,
                "网易云插件直接返回宿主原生 HTTPS 流，不使用自定义字节流",
            ))
        }

        fn seek_stream(_handle: u64, _offset: u64) -> Result<u64, PluginError> {
            Err(plugin_err(
                ErrorCode::InvalidRequest,
                "网易云插件不使用自定义字节流",
            ))
        }

        fn close_stream(_handle: u64) -> Result<(), PluginError> {
            Ok(())
        }

        fn sync_like(item_id: String, liked: bool) -> Result<(), PluginError> {
            let mut cache = load_cache();
            ensure_account(&mut cache);
            if cache.liked_playlist_id.is_none() {
                if let Some(first_id) = cache
                    .playlist_ids
                    .first()
                    .and_then(|id| id.strip_prefix("pl:").unwrap_or(id).parse::<u64>().ok())
                {
                    cache.liked_playlist_id = Some(first_id);
                } else if let Some(uid) = cache.account.as_ref().map(|a| a.user_id) {
                    let client = current_client(&mut cache);
                    if let Ok((playlists, liked_id)) = client.user_playlists_with_liked(uid) {
                        cache.playlist_ids = playlists.iter().map(|p| p.id.clone()).collect();
                        cache.liked_playlist_id = liked_id;
                        cache.put_items(&playlists);
                    }
                }
            }
            let liked_pid = cache.liked_playlist_id;
            let client = current_client(&mut cache);
            let res = client.sync_like(&item_id, liked, liked_pid).map_err(|msg| {
                host_log::log(
                    "warn",
                    &format!("sync_like({item_id}, {liked}) 失败：{msg}"),
                );
                plugin_err(ErrorCode::Unauthorized, msg)
            });
            if res.is_ok() {
                let normalized_id = if item_id.starts_with("song:") {
                    item_id.clone()
                } else {
                    format!("song:{item_id}")
                };
                if let Ok(num) = item_id
                    .strip_prefix("song:")
                    .unwrap_or(&item_id)
                    .parse::<u64>()
                {
                    if liked {
                        cache.liked_song_ids.insert(num);
                    } else {
                        cache.liked_song_ids.remove(&num);
                    }
                }
                if liked && !cache.items.contains_key(&normalized_id) {
                    let client = current_client(&mut cache);
                    if let Ok(Some(fresh)) = client.song_detail(&normalized_id) {
                        cache.items.insert(fresh.id.clone(), fresh);
                    }
                }
                if let Some(pid) = liked_pid {
                    let pl_key = format!("pl:{pid}");
                    if let Some(list) = cache.node_tracks.get_mut(&pl_key) {
                        list.retain(|existing| existing != &normalized_id);
                        if liked {
                            list.insert(0, normalized_id.clone());
                        }
                    }
                    if cache.browsed_node.as_deref() == Some(pl_key.as_str()) {
                        cache
                            .browsed_ids
                            .retain(|existing| existing != &normalized_id);
                        if liked {
                            cache.browsed_ids.insert(0, normalized_id.clone());
                        }
                    }
                    sync_liked_playlist_metadata(
                        &mut cache,
                        liked.then_some(normalized_id.as_str()),
                    );
                }
            }
            save_cache(&cache);
            res
        }

        fn report_play(_item_id: String, _played_ms: u64) -> Result<(), PluginError> {
            Ok(())
        }
    }

    impl ui_contribution::Guest for NeteasePlugin {
        fn status() -> ui_contribution::SourceStatus {
            let mut cache = load_cache();
            if read_secret(SECRET_MUSIC_U).is_none() {
                if cache.account.is_some() {
                    cache.clear_account();
                    save_cache(&cache);
                }
                return ui_contribution::SourceStatus {
                    connected: false,
                    supports_auth: true,
                    summary: "未登录".to_owned(),
                    account_name: None,
                    avatar_url: None,
                };
            }
            let needs_profile = cache
                .account
                .as_ref()
                .is_none_or(|account| !account.avatar_checked);
            if needs_profile {
                let client = current_client(&mut cache);
                if let Ok(Some(profile)) = client.account_profile() {
                    cache.account = Some(profile);
                    save_cache(&cache);
                }
            }
            if let Some(account) = &cache.account {
                ui_contribution::SourceStatus {
                    connected: true,
                    supports_auth: true,
                    summary: format!("已登录 {}", account.nickname),
                    account_name: Some(account.nickname.clone()),
                    avatar_url: account.avatar_url.clone(),
                }
            } else {
                ui_contribution::SourceStatus {
                    connected: true,
                    supports_auth: true,
                    summary: "已登录".to_owned(),
                    account_name: None,
                    avatar_url: None,
                }
            }
        }

        fn pages() -> Vec<ui_contribution::NavPage> {
            vec![
                ui_contribution::NavPage {
                    id: "home".to_owned(),
                    title: "首页".to_owned(),
                    icon: Some("home".to_owned()),
                },
                ui_contribution::NavPage {
                    id: "library".to_owned(),
                    title: "音乐库".to_owned(),
                    icon: Some("music".to_owned()),
                },
            ]
        }

        fn render(
            request: ui_contribution::PageRequest,
        ) -> Result<Vec<ui_contribution::Block>, String> {
            let mut cache = load_cache();
            match request.page_id.as_str() {
                "account" | "login" => render_account(&mut cache),
                "library" => render_library(&mut cache),
                _ => render_home(&mut cache),
            }
        }

        fn on_action(action_id: String, payload: String) -> Result<(), String> {
            let mut cache = load_cache();
            match action_id.as_str() {
                "refresh_node" => {
                    let target = payload.trim();
                    if target == "daily" || target == "featured" {
                        cache.daily_ids.clear();
                    } else if target == "cloud" {
                        cache.cloud_ids.clear();
                        cache.cloud_loaded = false;
                    } else if !target.is_empty() {
                        cache.node_tracks.remove(target);
                        if let Some(pid) = cache.liked_playlist_id
                            && target == format!("pl:{pid}")
                        {
                            cache.liked_song_ids.clear();
                        }
                    }
                    if cache.browsed_node.as_deref() == Some(target) {
                        cache.browsed_node = None;
                        cache.browsed_ids.clear();
                    }
                    save_cache(&cache);
                    Ok(())
                }
                "refresh_cache" => {
                    cache.playlist_ids.clear();
                    cache.recommend_playlist_ids.clear();
                    cache.daily_ids.clear();
                    cache.cloud_ids.clear();
                    cache.cloud_loaded = false;
                    cache.liked_song_ids.clear();
                    cache.node_tracks.clear();
                    cache.browsed_node = None;
                    cache.browsed_ids.clear();
                    save_cache(&cache);
                    Ok(())
                }
                "clear_search" | "back_home" => {
                    cache.last_search_query.clear();
                    cache.last_search_ids.clear();
                    cache.selected_playlist_id = None;
                    cache.selected_playlist_name = None;
                    cache.playlist_track_ids.clear();
                    save_cache(&cache);
                    Ok(())
                }
                "refresh_qr" => {
                    cache.qr_key = None;
                    save_cache(&cache);
                    Ok(())
                }
                "logout" => {
                    let _ = host_secrets::delete(SECRET_MUSIC_U);
                    let _ = host_secrets::delete(SECRET_CSRF);
                    cache.clear_account();
                    save_cache(&cache);
                    host_log::log("info", "已退出网易云账号并清空系统凭据");
                    Ok(())
                }
                _ => Ok(()),
            }
        }
    }

    impl lyrics_provider::Guest for NeteasePlugin {
        fn search(
            title: String,
            artist: String,
            _album: Option<String>,
            duration_ms: Option<u64>,
        ) -> Result<Vec<String>, String> {
            let query = if artist.trim().is_empty() {
                title.clone()
            } else {
                format!("{title} {artist}")
            };
            let mut cache = load_cache();
            let client = current_client(&mut cache);
            let songs = client.search_songs(&query, 5)?;
            save_cache(&cache);
            Ok(crate::client::filter_matching_lyric_ids(
                &songs,
                &title,
                &artist,
                duration_ms,
            ))
        }

        fn fetch(candidate_id: String) -> Result<lyrics_provider::LyricDocument, String> {
            let mut cache = load_cache();
            let client = current_client(&mut cache);
            let parsed = client.fetch_song_lyrics(&candidate_id)?;
            save_cache(&cache);
            let lines = parsed
                .into_iter()
                .map(|line| lyrics_provider::LyricLine {
                    start_ms: line.start_ms,
                    end_ms: line.end_ms,
                    words: vec![lyrics_provider::LyricWord {
                        start_ms: line.start_ms,
                        end_ms: line.end_ms,
                        text: line.text,
                    }],
                    translation: line.translation,
                    romaji: line.romaji,
                })
                .collect();
            Ok(lyrics_provider::LyricDocument {
                lines,
                offset_ms: 0,
                synced: true,
            })
        }
    }

    impl metadata_provider::Guest for NeteasePlugin {
        fn fetch_cover(
            _artist: String,
            _album: String,
        ) -> Result<Option<metadata_provider::Cover>, String> {
            Ok(None)
        }

        fn complete_tags(
            _title: String,
            _artist: String,
            _album: String,
        ) -> Result<Option<metadata_provider::TagCompletion>, String> {
            Ok(None)
        }
    }

    impl events::Guest for NeteasePlugin {
        fn on_event(event: events::HostEvent) {
            if event.kind == "track_changed" {
                host_log::log("debug", &format!("playback event: {}", event.payload_json));
            }
        }
    }

    impl audio_decoder::Guest for NeteasePlugin {
        fn probe(
            _header: Vec<u8>,
            _file_name: String,
        ) -> Result<Option<audio_decoder::ProbeInfo>, PluginError> {
            Ok(None)
        }

        fn open(_total_len: Option<u64>) -> Result<u64, PluginError> {
            Err(plugin_err(ErrorCode::InvalidRequest, "未提供自定义解码器"))
        }

        fn decode(
            _handle: u64,
            _max_frames: u32,
        ) -> Result<audio_decoder::DecodedChunk, PluginError> {
            Err(plugin_err(ErrorCode::InvalidRequest, "未提供自定义解码器"))
        }

        fn seek(_handle: u64, _frame: u64) -> Result<u64, PluginError> {
            Err(plugin_err(ErrorCode::InvalidRequest, "未提供自定义解码器"))
        }

        fn close(_handle: u64) -> Result<(), PluginError> {
            Ok(())
        }
    }

    impl dsp::Guest for NeteasePlugin {
        fn list_processors() -> Vec<dsp::ProcessorInfo> {
            Vec::new()
        }

        fn describe(_id: String) -> Result<Vec<dsp::Parameter>, String> {
            Err("未提供 DSP 处理器".to_owned())
        }

        fn configure(_id: String, _params: Vec<(String, String)>) -> Result<(), String> {
            Err("未提供 DSP 处理器".to_owned())
        }

        fn process(
            _id: String,
            _sample_rate: u32,
            _channels: u16,
            _interleaved_f32: Vec<f32>,
        ) -> Result<Vec<f32>, String> {
            Err("未提供 DSP 处理器".to_owned())
        }
    }

    export!(NeteasePlugin);
}
