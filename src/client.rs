//! 网易云音乐 WEAPI 协议客户端（与 WASM 宿主绑定解耦，方便原生单元测试）。

use serde_json::{Value, json};

use crate::crypto::{derive_secret_key, weapi_form_body};
use crate::state::{AccountProfile, CachedItem, CachedKind};

pub const REFERER: &str = "https://music.163.com/";
const USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) NeteaseMusic/3.1.17.204416 Chrome/128.0.0.0 Safari/537.36";

#[derive(Clone, Debug)]
pub struct HttpResp {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

pub trait HttpTransport {
    fn post_form(
        &self,
        url: &str,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    ) -> Result<HttpResp, String>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QrPollOutcome {
    Expired,
    Waiting,
    Scanned {
        nickname: Option<String>,
    },
    Authorized {
        music_u: String,
        csrf: Option<String>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedAudio {
    pub url: String,
    pub format_hint: Option<String>,
    pub bitrate_kbps: Option<u32>,
    pub duration_ms: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedLyricLine {
    pub start_ms: u32,
    pub end_ms: u32,
    pub text: String,
    pub translation: Option<String>,
    pub romaji: Option<String>,
}

pub struct NeteaseClient<'a, T: HttpTransport> {
    transport: &'a T,
    music_u: Option<String>,
    csrf: Option<String>,
    seed: u64,
}

impl<'a, T: HttpTransport> NeteaseClient<'a, T> {
    pub fn new(transport: &'a T, music_u: Option<String>, csrf: Option<String>, seed: u64) -> Self {
        Self {
            transport,
            music_u,
            csrf,
            seed,
        }
    }

    fn cookie_header(&self) -> String {
        let mut parts = vec![
            "os=pc".to_owned(),
            "appver=3.1.17.204416".to_owned(),
            "channel=netease".to_owned(),
            "NMTID=00CapstanPlugin001".to_owned(),
        ];
        if let Some(music_u) = self.music_u.as_deref().filter(|s| !s.trim().is_empty()) {
            let clean = music_u
                .trim()
                .strip_prefix("MUSIC_U=")
                .unwrap_or(music_u.trim());
            parts.push(format!("MUSIC_U={clean}"));
        }
        if let Some(csrf) = self.csrf.as_deref().filter(|s| !s.trim().is_empty()) {
            parts.push(format!("__csrf={}", csrf.trim()));
        }
        parts.join("; ")
    }

    fn weapi_post(
        &self,
        url: &str,
        mut payload: Value,
    ) -> Result<(Value, Vec<(String, String)>), String> {
        let csrf = self.csrf.as_deref().unwrap_or_default().trim();
        if let Some(obj) = payload.as_object_mut() {
            obj.entry("csrf_token".to_owned())
                .or_insert_with(|| Value::String(csrf.to_owned()));
        }
        let target_url = if url.contains("csrf_token=") {
            url.to_owned()
        } else if url.contains('?') {
            format!("{url}&csrf_token={csrf}")
        } else {
            format!("{url}?csrf_token={csrf}")
        };
        let json_str = payload.to_string();
        let secret_key = derive_secret_key(self.seed, &json_str);
        let form = weapi_form_body(&json_str, &secret_key);
        let headers = vec![
            (
                "content-type".to_owned(),
                "application/x-www-form-urlencoded".to_owned(),
            ),
            ("referer".to_owned(), REFERER.to_owned()),
            ("user-agent".to_owned(), USER_AGENT.to_owned()),
            ("cookie".to_owned(), self.cookie_header()),
        ];
        let resp = self
            .transport
            .post_form(&target_url, headers, form.into_bytes())?;
        if resp.status >= 400 {
            return Err(format!("网易云接口返回 HTTP {}", resp.status));
        }
        let value: Value = serde_json::from_slice(&resp.body)
            .map_err(|error| format!("网易云响应 JSON 解析失败：{error}"))?;
        Ok((value, resp.headers))
    }

    pub fn qr_create_key(&self) -> Result<String, String> {
        // type=3 表示 PC 客户端扫码登录（区别于 type=1 网页端）。
        let (value, _) = self.weapi_post(
            "https://music.163.com/weapi/login/qrcode/unikey",
            json!({ "type": 3 }),
        )?;
        value
            .get("unikey")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .ok_or_else(|| "未能获取网易云二维码 unikey".to_owned())
    }

    pub fn qr_check(&self, unikey: &str) -> Result<QrPollOutcome, String> {
        let (value, headers) = self.weapi_post(
            "https://music.163.com/weapi/login/qrcode/client/login",
            json!({ "type": 3, "key": unikey }),
        )?;
        let code = value.get("code").and_then(Value::as_i64).unwrap_or(0);
        match code {
            800 => Ok(QrPollOutcome::Expired),
            801 => Ok(QrPollOutcome::Waiting),
            802 => {
                let nickname = value
                    .get("nickname")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                Ok(QrPollOutcome::Scanned { nickname })
            }
            803 => {
                let music_u = extract_cookie(&headers, "MUSIC_U")
                    .ok_or_else(|| "扫码确认成功但响应未携带 MUSIC_U 凭据".to_owned())?;
                let csrf = extract_cookie(&headers, "__csrf");
                Ok(QrPollOutcome::Authorized { music_u, csrf })
            }
            other => {
                let msg = value
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("未知状态");
                Err(format!("扫码登录状态异常（code={other}）：{msg}"))
            }
        }
    }

    pub fn account_profile(&self) -> Result<Option<AccountProfile>, String> {
        let (value, _) =
            self.weapi_post("https://music.163.com/weapi/w/nuser/account/get", json!({}))?;
        let Some(profile) = value.get("profile").filter(|v| v.is_object()) else {
            return Ok(None);
        };
        let user_id = profile
            .get("userId")
            .and_then(Value::as_u64)
            .or_else(|| {
                value
                    .get("account")
                    .and_then(|acc| acc.get("id"))
                    .and_then(Value::as_u64)
            })
            .unwrap_or(0);
        if user_id == 0 {
            return Ok(None);
        }
        let nickname = profile
            .get("nickname")
            .and_then(Value::as_str)
            .unwrap_or("网易云用户")
            .to_owned();
        let avatar_url = profile
            .get("avatarUrl")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(normalize_cover_url);
        Ok(Some(AccountProfile {
            user_id,
            nickname,
            avatar_url,
            avatar_checked: true,
        }))
    }

    pub fn search_songs(&self, query: &str, limit: u32) -> Result<Vec<CachedItem>, String> {
        let (value, _) = self.weapi_post(
            "https://music.163.com/weapi/cloudsearch/get/web",
            json!({
                "s": query,
                "type": 1,
                "limit": limit.clamp(1, 50),
                "offset": 0,
                "total": true,
            }),
        )?;
        let Some(songs) = value
            .get("result")
            .and_then(|res| res.get("songs"))
            .and_then(Value::as_array)
        else {
            return Ok(Vec::new());
        };
        Ok(songs.iter().filter_map(parse_song_item).collect())
    }

    pub fn search_artists(&self, query: &str, limit: u32) -> Result<Vec<CachedItem>, String> {
        let (value, _) = self.weapi_post(
            "https://music.163.com/weapi/cloudsearch/get/web",
            json!({
                "s": query,
                "type": 100,
                "limit": limit.clamp(1, 30),
                "offset": 0,
                "total": true,
            }),
        )?;
        let Some(artists) = value
            .get("result")
            .and_then(|res| res.get("artists"))
            .and_then(Value::as_array)
        else {
            return Ok(Vec::new());
        };
        Ok(artists
            .iter()
            .filter_map(parse_artist_search_item)
            .collect())
    }

    pub fn search_albums(&self, query: &str, limit: u32) -> Result<Vec<CachedItem>, String> {
        let (value, _) = self.weapi_post(
            "https://music.163.com/weapi/cloudsearch/get/web",
            json!({
                "s": query,
                "type": 10,
                "limit": limit.clamp(1, 30),
                "offset": 0,
                "total": true,
            }),
        )?;
        let Some(albums) = value
            .get("result")
            .and_then(|res| res.get("albums"))
            .and_then(Value::as_array)
        else {
            return Ok(Vec::new());
        };
        Ok(albums.iter().filter_map(parse_album_search_item).collect())
    }

    pub fn search_playlists(&self, query: &str, limit: u32) -> Result<Vec<CachedItem>, String> {
        let (value, _) = self.weapi_post(
            "https://music.163.com/weapi/cloudsearch/get/web",
            json!({
                "s": query,
                "type": 1000,
                "limit": limit.clamp(1, 30),
                "offset": 0,
                "total": true,
            }),
        )?;
        let Some(playlists) = value
            .get("result")
            .and_then(|res| res.get("playlists"))
            .and_then(Value::as_array)
        else {
            return Ok(Vec::new());
        };
        Ok(playlists
            .iter()
            .filter_map(parse_playlist_search_item)
            .collect())
    }

    pub fn song_detail(&self, song_id: &str) -> Result<Option<CachedItem>, String> {
        let raw_id = song_id.strip_prefix("song:").unwrap_or(song_id);
        let id_num: u64 = raw_id
            .parse()
            .map_err(|_| format!("无效歌曲 ID：{song_id}"))?;
        let c_json =
            serde_json::to_string(&[json!({ "id": id_num })]).unwrap_or_else(|_| "[]".to_owned());
        let (value, _) = self.weapi_post(
            "https://music.163.com/weapi/v3/song/detail",
            json!({ "c": c_json }),
        )?;
        Ok(value
            .get("songs")
            .and_then(Value::as_array)
            .and_then(|songs| songs.first())
            .and_then(parse_song_item))
    }

    pub fn daily_recommend_songs(&self) -> Result<Vec<CachedItem>, String> {
        let (value, _) = self.weapi_post(
            "https://music.163.com/weapi/v3/discovery/recommend/songs",
            json!({}),
        )?;
        let Some(songs) = value
            .get("data")
            .and_then(|d| d.get("dailySongs"))
            .and_then(Value::as_array)
        else {
            return Ok(Vec::new());
        };
        Ok(songs.iter().filter_map(parse_song_item).collect())
    }

    pub fn user_playlists(&self, uid: u64) -> Result<Vec<CachedItem>, String> {
        self.user_playlists_with_liked(uid).map(|(items, _)| items)
    }

    pub fn user_playlists_with_liked(
        &self,
        uid: u64,
    ) -> Result<(Vec<CachedItem>, Option<u64>), String> {
        let (value, _) = self.weapi_post(
            "https://music.163.com/weapi/user/playlist",
            json!({
                "uid": uid,
                "limit": 30,
                "offset": 0,
                "includeVideo": false,
            }),
        )?;
        let Some(list) = value.get("playlist").and_then(Value::as_array) else {
            return Ok((Vec::new(), None));
        };
        let liked_id = list
            .iter()
            .find(|pl| pl.get("specialType").and_then(Value::as_u64) == Some(5))
            .or_else(|| {
                list.iter()
                    .find(|pl| pl.get("userId").and_then(Value::as_u64) == Some(uid))
            })
            .and_then(|pl| pl.get("id").and_then(Value::as_u64));
        let items = list.iter().filter_map(parse_playlist_item).collect();
        Ok((items, liked_id))
    }

    pub fn recommended_playlists(&self, limit: u32) -> Result<Vec<CachedItem>, String> {
        let (value, _) = self.weapi_post(
            "https://music.163.com/weapi/personalized/playlist",
            json!({
                "limit": limit.clamp(1, 30),
                "total": true,
                "n": 1000,
            }),
        )?;
        let Some(list) = value.get("result").and_then(Value::as_array) else {
            return Ok(Vec::new());
        };
        Ok(list
            .iter()
            .filter_map(parse_recommended_playlist_item)
            .collect())
    }

    pub fn playlist_tracks(&self, playlist_id: &str) -> Result<Vec<CachedItem>, String> {
        self.playlist_tracks_with_meta(playlist_id)
            .map(|(items, _)| items)
    }

    pub fn playlist_tracks_with_meta(
        &self,
        playlist_id: &str,
    ) -> Result<(Vec<CachedItem>, bool), String> {
        let raw_id = playlist_id.strip_prefix("pl:").unwrap_or(playlist_id);
        let id_num: u64 = raw_id
            .parse()
            .map_err(|_| format!("无效歌单 ID：{playlist_id}"))?;
        let (value, _) = self.weapi_post(
            "https://music.163.com/weapi/v6/playlist/detail",
            json!({
                "id": id_num,
                "n": 1000,
                "s": 8,
            }),
        )?;
        let Some(playlist) = value.get("playlist") else {
            return Ok((Vec::new(), false));
        };
        let is_liked_playlist = playlist.get("specialType").and_then(Value::as_u64) == Some(5);
        let initial_tracks: Vec<CachedItem> = playlist
            .get("tracks")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(parse_song_item).collect())
            .unwrap_or_default();

        let track_ids: Vec<u64> = playlist
            .get("trackIds")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|entry| entry.get("id").and_then(Value::as_u64))
                    .collect()
            })
            .unwrap_or_default();
        if track_ids.is_empty() {
            return Ok((initial_tracks, is_liked_playlist));
        }

        let mut by_id: std::collections::HashMap<u64, CachedItem> =
            std::collections::HashMap::with_capacity(track_ids.len());
        for item in initial_tracks {
            if let Some(num) = item
                .id
                .strip_prefix("song:")
                .and_then(|s| s.parse::<u64>().ok())
            {
                by_id.insert(num, item);
            }
        }

        let missing: Vec<u64> = track_ids
            .iter()
            .copied()
            .filter(|id| !by_id.contains_key(id))
            .collect();
        for chunk in missing.chunks(500) {
            let entries: Vec<Value> = chunk.iter().map(|id| json!({ "id": id })).collect();
            let c_json = serde_json::to_string(&entries).unwrap_or_else(|_| "[]".to_owned());
            if let Ok((detail_val, _)) = self.weapi_post(
                "https://music.163.com/weapi/v3/song/detail",
                json!({ "c": c_json }),
            ) && let Some(songs) = detail_val.get("songs").and_then(Value::as_array)
            {
                for song in songs.iter().filter_map(parse_song_item) {
                    if let Some(num) = song
                        .id
                        .strip_prefix("song:")
                        .and_then(|s| s.parse::<u64>().ok())
                    {
                        by_id.insert(num, song);
                    }
                }
            }
        }

        Ok((
            track_ids
                .into_iter()
                .filter_map(|id| by_id.remove(&id))
                .collect(),
            is_liked_playlist,
        ))
    }

    pub fn album_detail(
        &self,
        album_id: &str,
    ) -> Result<(Option<CachedItem>, Vec<CachedItem>), String> {
        let raw_id = album_id.strip_prefix("alb:").unwrap_or(album_id);
        let id_num: u64 = raw_id
            .parse()
            .map_err(|_| format!("无效专辑 ID：{album_id}"))?;
        let url = format!("https://music.163.com/weapi/v1/album/{id_num}");
        let (value, _) = self.weapi_post(&url, json!({}))?;
        let album_meta = value.get("album").and_then(|al| {
            let title = al.get("name").and_then(Value::as_str)?.to_owned();
            let (artists, artist_links) = extract_artists(
                al.get("artists").and_then(Value::as_array),
                al.get("artist"),
            );
            let artist_id = artist_links.first().map(|(_, id)| id.clone());
            let artist = (!artists.is_empty()).then(|| artists.join(" / "));
            let cover_url = al
                .get("picUrl")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(normalize_cover_url);
            Some(CachedItem {
                id: format!("alb:{id_num}"),
                kind: CachedKind::Album,
                title,
                subtitle: artist.clone(),
                artist,
                artist_id,
                artist_links,
                album: None,
                album_id: Some(format!("alb:{id_num}")),
                duration_ms: None,
                cover_url,
            })
        });
        let fallback_cover = album_meta.as_ref().and_then(|m| m.cover_url.clone());
        let fallback_album = album_meta.as_ref().map(|m| m.title.clone());
        let fallback_album_id = Some(format!("alb:{id_num}"));
        let songs: Vec<CachedItem> = value
            .get("songs")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(parse_song_item)
                    .map(|mut song| {
                        if song.cover_url.is_none() {
                            song.cover_url.clone_from(&fallback_cover);
                        }
                        if song.album.is_none() {
                            song.album.clone_from(&fallback_album);
                        }
                        if song.album_id.is_none() {
                            song.album_id.clone_from(&fallback_album_id);
                        }
                        song
                    })
                    .collect()
            })
            .unwrap_or_default();
        Ok((album_meta, songs))
    }

    pub fn artist_detail(
        &self,
        artist_id: &str,
    ) -> Result<(Option<CachedItem>, Vec<CachedItem>), String> {
        let raw_id = artist_id.strip_prefix("art:").unwrap_or(artist_id);
        let id_num: u64 = raw_id
            .parse()
            .map_err(|_| format!("无效艺术家 ID：{artist_id}"))?;
        let url = format!("https://music.163.com/weapi/v1/artist/{id_num}");
        let (value, _) = self.weapi_post(&url, json!({}))?;
        let artist_meta = value.get("artist").and_then(|art| {
            let title = art.get("name").and_then(Value::as_str)?.to_owned();
            let album_size = art.get("albumSize").and_then(Value::as_u64).unwrap_or(0);
            let music_size = art.get("musicSize").and_then(Value::as_u64).unwrap_or(0);
            let subtitle = if album_size > 0 {
                Some(format!("{album_size} 张专辑"))
            } else if music_size > 0 {
                Some(format!("{music_size} 首曲目"))
            } else {
                None
            };
            let cover_url = art
                .get("picUrl")
                .or_else(|| art.get("img1v1Url"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(normalize_cover_url);
            let art_id = format!("art:{id_num}");
            Some(CachedItem {
                id: art_id.clone(),
                kind: CachedKind::Artist,
                title: title.clone(),
                subtitle,
                artist: None,
                artist_id: Some(art_id.clone()),
                artist_links: vec![(title, art_id)],
                album: None,
                album_id: None,
                duration_ms: None,
                cover_url,
            })
        });
        let songs: Vec<CachedItem> = value
            .get("hotSongs")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(parse_song_item).collect())
            .unwrap_or_default();
        Ok((artist_meta, songs))
    }

    pub fn user_liked_ids(&self, user_id: u64) -> Result<Vec<u64>, String> {
        let (value, _) = self.weapi_post(
            "https://music.163.com/weapi/song/like/get",
            json!({ "uid": user_id }),
        )?;
        let ids = value
            .get("ids")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|entry| {
                        entry
                            .as_u64()
                            .or_else(|| entry.as_str().and_then(|s| s.parse::<u64>().ok()))
                    })
                    .collect()
            })
            .unwrap_or_default();
        Ok(ids)
    }

    pub fn user_cloud_songs(&self) -> Result<Vec<CachedItem>, String> {
        if self.music_u.as_deref().is_none_or(|s| s.trim().is_empty()) {
            return Ok(Vec::new());
        }
        const PAGE_LIMIT: usize = 200;
        const MAX_CLOUD_SONGS: usize = 2000;
        let mut all = Vec::new();
        let mut offset = 0usize;
        while all.len() < MAX_CLOUD_SONGS {
            let (value, _) = self.weapi_post(
                "https://music.163.com/weapi/v1/cloud/get",
                json!({
                    "limit": PAGE_LIMIT,
                    "offset": offset,
                }),
            )?;
            let Some(entries) = value.get("data").and_then(Value::as_array) else {
                break;
            };
            if entries.is_empty() {
                break;
            }
            all.extend(entries.iter().filter_map(parse_cloud_song_item));
            let has_more = value
                .get("hasMore")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if !has_more || entries.len() < PAGE_LIMIT {
                break;
            }
            offset += entries.len();
        }
        Ok(all)
    }

    pub fn resolve_song_url(
        &self,
        song_id: &str,
        preferred_level: &str,
    ) -> Result<ResolvedAudio, String> {
        let raw_id = song_id.strip_prefix("song:").unwrap_or(song_id);
        let id_num: u64 = raw_id
            .parse()
            .map_err(|_| format!("无效歌曲 ID：{song_id}"))?;

        let levels = quality_fallback_chain(preferred_level);
        for level in levels {
            let Ok((value, _)) = self.weapi_post(
                "https://interface.music.163.com/weapi/song/enhance/player/url/v1",
                json!({
                    "ids": format!("[{id_num}]"),
                    "level": level,
                    "encodeType": "flac",
                }),
            ) else {
                continue;
            };
            if let Some(resolved) = value
                .get("data")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(parse_resolved_audio_entry)
            {
                return Ok(resolved);
            }
        }

        // 云盘私有上传或未匹配曲目在 player/url/v1 下可能返回空链接，回退经典 v0 与 download/url 接口。
        for (url, payload) in [
            (
                "https://music.163.com/weapi/song/enhance/player/url",
                json!({
                    "ids": format!("[{id_num}]"),
                    "br": 999_000,
                }),
            ),
            (
                "https://music.163.com/weapi/song/enhance/download/url",
                json!({
                    "id": id_num,
                    "br": 999_000,
                }),
            ),
        ] {
            let Ok((value, _)) = self.weapi_post(url, payload) else {
                continue;
            };
            let entry = value.get("data").and_then(|data| {
                data.as_array()
                    .and_then(|arr| arr.first())
                    .or_else(|| data.is_object().then_some(data))
            });
            if let Some(resolved) = entry.and_then(parse_resolved_audio_entry) {
                return Ok(resolved);
            }
        }
        Err("网易云未返回可播放地址（可能是版权受限或需要登录对应权益账号）".to_owned())
    }

    fn radio_like(&self, id_num: u64, liked: bool) -> Result<(), String> {
        let (value, _) = self.weapi_post(
            "https://music.163.com/weapi/radio/like",
            json!({
                "alg": "itembased",
                "trackId": id_num,
                "like": liked,
                "time": "3",
            }),
        )?;
        let code = value.get("code").and_then(Value::as_i64).unwrap_or(0);
        if code == 200 {
            Ok(())
        } else {
            let detail = value
                .get("message")
                .or_else(|| value.get("msg"))
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty());
            match detail {
                Some(msg) => Err(format!("网易云红心同步失败（code={code}，{msg}）")),
                None => Err(format!("网易云红心同步失败（code={code}）")),
            }
        }
    }

    pub fn manipulate_playlist_tracks(
        &self,
        playlist_id: u64,
        song_id: u64,
        add: bool,
    ) -> Result<(), String> {
        let (value, _) = self.weapi_post(
            "https://music.163.com/weapi/playlist/manipulate/tracks",
            json!({
                "op": if add { "add" } else { "del" },
                "pid": playlist_id,
                "trackIds": format!("[{song_id}]"),
                "imme": "true",
            }),
        )?;
        let code = value
            .get("body")
            .and_then(|body| body.get("code"))
            .and_then(Value::as_i64)
            .or_else(|| value.get("code").and_then(Value::as_i64))
            .unwrap_or(0);
        // 502 表示该歌曲已在目标歌单中，收藏语义下视为已同步成功。
        if code == 200 || (add && code == 502) {
            Ok(())
        } else {
            let detail = value
                .get("message")
                .or_else(|| value.get("msg"))
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty());
            match detail {
                Some(msg) => Err(format!("网易云歌单操作失败（code={code}，{msg}）")),
                None => Err(format!("网易云歌单操作失败（code={code}）")),
            }
        }
    }

    pub fn sync_like(
        &self,
        song_id: &str,
        liked: bool,
        liked_playlist_id: Option<u64>,
    ) -> Result<(), String> {
        if self.music_u.as_deref().is_none_or(|s| s.trim().is_empty()) {
            return Err("同步红心需要先登录网易云账号".to_owned());
        }
        let raw_id = song_id.strip_prefix("song:").unwrap_or(song_id);
        let id_num: u64 = raw_id
            .parse()
            .map_err(|_| format!("无效歌曲 ID：{song_id}"))?;

        // 旧接口 `/weapi/radio/like` 对超过 32 位有符号整数上限的新曲目常触发风控 524，
        // 此时优先直接操作「我喜欢的音乐」歌单，失败时再回退。
        let prefer_playlist = id_num > i32::MAX as u64 && liked_playlist_id.is_some();
        if prefer_playlist {
            if let Some(pid) = liked_playlist_id {
                if self.manipulate_playlist_tracks(pid, id_num, liked).is_ok() {
                    return Ok(());
                }
            }
            return self.radio_like(id_num, liked);
        }

        match self.radio_like(id_num, liked) {
            Ok(()) => Ok(()),
            Err(primary_err) => {
                if let Some(pid) = liked_playlist_id {
                    self.manipulate_playlist_tracks(pid, id_num, liked)
                        .map_err(|fallback_err| format!("{primary_err}；回退失败：{fallback_err}"))
                } else {
                    Err(primary_err)
                }
            }
        }
    }

    pub fn fetch_song_lyrics(&self, song_id: &str) -> Result<Vec<ParsedLyricLine>, String> {
        let raw_id = song_id.strip_prefix("song:").unwrap_or(song_id);
        let id_num: u64 = raw_id
            .parse()
            .map_err(|_| format!("无效歌曲 ID：{song_id}"))?;
        let (value, _) = self.weapi_post(
            "https://music.163.com/weapi/song/lyric",
            json!({
                "id": id_num,
                "lv": -1,
                "kv": -1,
                "tv": -1,
                "rv": -1,
                "yv": -1,
                "ytv": -1,
                "yrv": -1,
            }),
        )?;
        if value.get("nolyric").and_then(Value::as_bool) == Some(true)
            || value.get("pureMusic").and_then(Value::as_bool) == Some(true)
        {
            return Ok(Vec::new());
        }
        let raw_lrc = value
            .get("lrc")
            .and_then(|lrc| lrc.get("lyric"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        let mut lines = parse_lrc(raw_lrc);
        if !has_substantive_lyric_lines(&lines) {
            return Ok(Vec::new());
        }

        let tlyric =
            lyric_field_text(&value, "tlyric").or_else(|| lyric_field_text(&value, "ytlrc"));
        if let Some(raw_tlyric) = tlyric {
            let aux = parse_lrc(raw_tlyric);
            align_auxiliary_lyrics(&mut lines, &aux, true);
        }

        let romalrc =
            lyric_field_text(&value, "romalrc").or_else(|| lyric_field_text(&value, "yromalrc"));
        if let Some(raw_roma) = romalrc {
            let aux = parse_lrc(raw_roma);
            align_auxiliary_lyrics(&mut lines, &aux, false);
        }

        Ok(lines)
    }
}

pub fn quality_fallback_chain(preferred: &str) -> Vec<&'static str> {
    match preferred.trim().to_ascii_lowercase().as_str() {
        "hires" => vec!["hires", "lossless", "exhigh", "standard"],
        "lossless" => vec!["lossless", "exhigh", "standard"],
        "exhigh" => vec!["exhigh", "standard"],
        _ => vec!["standard"],
    }
}

pub fn upgrade_https(url: &str) -> String {
    if let Some(rest) = url.strip_prefix("http://") {
        format!("https://{rest}")
    } else {
        url.to_owned()
    }
}

pub fn extract_cookie(headers: &[(String, String)], cookie_name: &str) -> Option<String> {
    let prefix = format!("{cookie_name}=");
    for (name, value) in headers {
        if !name.eq_ignore_ascii_case("set-cookie") {
            continue;
        }
        for part in value.split(';') {
            let trimmed = part.trim();
            if let Some(val) = trimmed.strip_prefix(&prefix)
                && !val.is_empty()
            {
                return Some(val.to_owned());
            }
        }
    }
    None
}

/// 统一封面 URL 为 HTTPS 并保留原图地址，由宿主拉取一次后按界面档位本地缩放。
fn normalize_cover_url(raw: &str) -> String {
    let url = upgrade_https(raw.trim());
    let Some((base, query)) = url.split_once('?') else {
        return url;
    };
    let kept: Vec<&str> = query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .filter(|pair| {
            let key = pair.split_once('=').map_or(*pair, |(k, _)| k);
            !key.eq_ignore_ascii_case("param")
        })
        .collect();
    if kept.is_empty() {
        base.to_owned()
    } else {
        format!("{base}?{}", kept.join("&"))
    }
}

fn parse_resolved_audio_entry(entry: &Value) -> Option<ResolvedAudio> {
    let raw_url = entry
        .get("url")
        .and_then(Value::as_str)
        .filter(|u| !u.trim().is_empty())?;
    let url = upgrade_https(raw_url);
    let format_hint = entry
        .get("type")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.to_ascii_lowercase());
    let bitrate_kbps = entry
        .get("br")
        .and_then(Value::as_u64)
        .filter(|&br| br > 0)
        .map(|br| (br / 1000) as u32);
    let duration_ms = entry
        .get("time")
        .and_then(Value::as_u64)
        .filter(|&ms| ms > 0);
    Some(ResolvedAudio {
        url,
        format_hint,
        bitrate_kbps,
        duration_ms,
    })
}

fn parse_cloud_song_item(entry: &Value) -> Option<CachedItem> {
    let simple = entry.get("simpleSong");
    let id = entry
        .get("songId")
        .and_then(Value::as_u64)
        .or_else(|| simple.and_then(|s| s.get("id")).and_then(Value::as_u64))?;
    let title = entry
        .get("songName")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            simple
                .and_then(|s| s.get("name"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .or_else(|| {
            entry
                .get("fileName")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|file| file.rsplit_once('.').map_or(file, |(stem, _)| stem))
        })?
        .to_owned();

    let (artists, artist_links) = extract_artists(
        simple
            .and_then(|s| s.get("ar").or_else(|| s.get("artists")))
            .and_then(Value::as_array),
        None,
    );
    let artist_id = artist_links.first().map(|(_, aid)| aid.clone());
    let artist = if !artists.is_empty() {
        Some(artists.join(" / "))
    } else {
        entry
            .get("artist")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "未知")
            .map(str::to_owned)
    };

    let album_obj = simple.and_then(|s| s.get("al").or_else(|| s.get("album")));
    let album = album_obj
        .and_then(|al| al.get("name"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            entry
                .get("album")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != "未知")
        })
        .map(str::to_owned);
    let album_id = album_obj
        .and_then(|al| al.get("id"))
        .and_then(Value::as_u64)
        .filter(|&al_id| al_id > 0)
        .map(|al_id| format!("alb:{al_id}"));
    let cover_url = album_obj
        .and_then(|al| al.get("picUrl"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(normalize_cover_url);
    let duration_ms = simple
        .and_then(|s| s.get("dt").or_else(|| s.get("duration")))
        .and_then(Value::as_u64)
        .filter(|&ms| ms > 0);
    Some(CachedItem {
        id: format!("song:{id}"),
        kind: CachedKind::Track,
        title,
        subtitle: artist.clone(),
        artist,
        artist_id,
        artist_links,
        album,
        album_id,
        duration_ms,
        cover_url,
    })
}

fn push_artist_entry(entry: &Value, names: &mut Vec<String>, links: &mut Vec<(String, String)>) {
    let Some(name) = entry
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return;
    };
    names.push(name.to_owned());
    if let Some(aid) = entry.get("id").and_then(Value::as_u64).filter(|&id| id > 0) {
        links.push((name.to_owned(), format!("art:{aid}")));
    }
}

fn extract_artists(
    artist_arr: Option<&Vec<Value>>,
    fallback: Option<&Value>,
) -> (Vec<String>, Vec<(String, String)>) {
    let mut names = Vec::new();
    let mut links = Vec::new();
    if let Some(arr) = artist_arr {
        for entry in arr {
            push_artist_entry(entry, &mut names, &mut links);
        }
    }
    if names.is_empty()
        && let Some(single) = fallback
    {
        push_artist_entry(single, &mut names, &mut links);
    }
    (names, links)
}

fn parse_song_item(song: &Value) -> Option<CachedItem> {
    let id = song.get("id").and_then(Value::as_u64)?;
    let title = song.get("name").and_then(Value::as_str)?.to_owned();
    let artist_arr = song
        .get("ar")
        .or_else(|| song.get("artists"))
        .and_then(Value::as_array);
    let (artists, artist_links) = extract_artists(artist_arr, None);
    let artist_id = artist_links.first().map(|(_, aid)| aid.clone());
    let artist = (!artists.is_empty()).then(|| artists.join(" / "));
    let album_obj = song.get("al").or_else(|| song.get("album"));
    let album = album_obj
        .and_then(|al| al.get("name"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let album_id = album_obj
        .and_then(|al| al.get("id"))
        .and_then(Value::as_u64)
        .filter(|&al_id| al_id > 0)
        .map(|al_id| format!("alb:{al_id}"));
    let cover_url = album_obj
        .and_then(|al| al.get("picUrl"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(normalize_cover_url);
    let duration_ms = song
        .get("dt")
        .or_else(|| song.get("duration"))
        .and_then(Value::as_u64)
        .filter(|&ms| ms > 0);
    Some(CachedItem {
        id: format!("song:{id}"),
        kind: CachedKind::Track,
        title,
        subtitle: artist.clone(),
        artist,
        artist_id,
        artist_links,
        album,
        album_id,
        duration_ms,
        cover_url,
    })
}

fn parse_artist_search_item(art: &Value) -> Option<CachedItem> {
    let id = art.get("id").and_then(Value::as_u64).filter(|&n| n > 0)?;
    let title = art
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_owned();
    let album_size = art.get("albumSize").and_then(Value::as_u64).unwrap_or(0);
    let music_size = art.get("musicSize").and_then(Value::as_u64).unwrap_or(0);
    let subtitle = if album_size > 0 {
        Some(format!("{album_size} 张专辑"))
    } else if music_size > 0 {
        Some(format!("{music_size} 首曲目"))
    } else {
        None
    };
    let cover_url = art
        .get("picUrl")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            art.get("img1v1Url")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
        })
        .map(normalize_cover_url);
    let art_id = format!("art:{id}");
    Some(CachedItem {
        id: art_id.clone(),
        kind: CachedKind::Artist,
        title: title.clone(),
        subtitle,
        artist: None,
        artist_id: Some(art_id.clone()),
        artist_links: vec![(title, art_id)],
        album: None,
        album_id: None,
        duration_ms: None,
        cover_url,
    })
}

fn parse_album_search_item(al: &Value) -> Option<CachedItem> {
    let id = al.get("id").and_then(Value::as_u64).filter(|&n| n > 0)?;
    let title = al
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_owned();
    let (artists, artist_links) = extract_artists(
        al.get("artists").and_then(Value::as_array),
        al.get("artist"),
    );
    let artist = (!artists.is_empty()).then(|| artists.join(" / "));
    let artist_id = artist_links.first().map(|(_, aid)| aid.clone());
    let size = al.get("size").and_then(Value::as_u64).unwrap_or(0);
    let subtitle = match (artist.as_deref(), size) {
        (Some(art), n) if n > 0 => Some(format!("{art} │ {n} 首")),
        (Some(art), _) => Some(art.to_owned()),
        (None, n) if n > 0 => Some(format!("{n} 首")),
        (None, _) => None,
    };
    let cover_url = al
        .get("picUrl")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(normalize_cover_url);
    Some(CachedItem {
        id: format!("alb:{id}"),
        kind: CachedKind::Album,
        title,
        subtitle,
        artist,
        artist_id,
        artist_links,
        album: None,
        album_id: Some(format!("alb:{id}")),
        duration_ms: None,
        cover_url,
    })
}

fn parse_playlist_search_item(pl: &Value) -> Option<CachedItem> {
    let id = pl.get("id").and_then(Value::as_u64).filter(|&n| n > 0)?;
    let title = pl
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_owned();
    let track_count = pl.get("trackCount").and_then(Value::as_u64).unwrap_or(0);
    let creator = pl
        .get("creator")
        .and_then(|c| c.get("nickname"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let subtitle = match (creator, track_count) {
        (Some(name), n) if n > 0 => Some(format!("{name} │ {n} 首")),
        (Some(name), _) => Some(name.to_owned()),
        (None, n) if n > 0 => Some(format!("{n} 首")),
        (None, _) => None,
    };
    let cover_url = pl
        .get("coverImgUrl")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(normalize_cover_url);
    Some(CachedItem {
        id: format!("pl:{id}"),
        kind: CachedKind::Playlist,
        title,
        subtitle,
        artist: None,
        artist_id: None,
        artist_links: Vec::new(),
        album: None,
        album_id: None,
        duration_ms: None,
        cover_url,
    })
}

fn parse_playlist_item(pl: &Value) -> Option<CachedItem> {
    let id = pl.get("id").and_then(Value::as_u64)?;
    let title = pl.get("name").and_then(Value::as_str)?.to_owned();
    let track_count = pl.get("trackCount").and_then(Value::as_u64).unwrap_or(0);
    let cover_url = pl
        .get("coverImgUrl")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(normalize_cover_url);
    Some(CachedItem {
        id: format!("pl:{id}"),
        kind: CachedKind::Playlist,
        title,
        subtitle: Some(format!("{track_count} 首")),
        artist: None,
        artist_id: None,
        artist_links: Vec::new(),
        album: None,
        album_id: None,
        duration_ms: None,
        cover_url,
    })
}

fn parse_recommended_playlist_item(pl: &Value) -> Option<CachedItem> {
    let id = pl.get("id").and_then(Value::as_u64)?;
    let title = pl.get("name").and_then(Value::as_str)?.to_owned();
    let track_count = pl.get("trackCount").and_then(Value::as_u64).unwrap_or(0);
    let play_count = pl.get("playCount").and_then(Value::as_u64).unwrap_or(0);
    let cover_url = pl
        .get("picUrl")
        .or_else(|| pl.get("coverImgUrl"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(normalize_cover_url);
    let subtitle = if play_count >= 10_000 {
        format!("{} 万次播放 · {} 首", play_count / 10_000, track_count)
    } else if track_count > 0 {
        format!("{track_count} 首")
    } else {
        "精选歌单".to_owned()
    };
    Some(CachedItem {
        id: format!("pl:{id}"),
        kind: CachedKind::Playlist,
        title,
        subtitle: Some(subtitle),
        artist: None,
        artist_id: None,
        artist_links: Vec::new(),
        album: None,
        album_id: None,
        duration_ms: None,
        cover_url,
    })
}

/// 解析 LRC 文本。小数分隔符支持 `.` 和网易云部分曲目使用的 `:`，也支持同行多时间戳。
pub fn parse_lrc(lrc: &str) -> Vec<ParsedLyricLine> {
    let mut entries: Vec<(u32, String)> = Vec::new();
    for raw_line in lrc.lines() {
        let mut rest = raw_line.trim();
        let mut stamps = Vec::new();
        while let Some(after_open) = rest.strip_prefix('[') {
            let Some(close) = after_open.find(']') else {
                break;
            };
            let tag = &after_open[..close];
            if let Some(ms) = parse_lrc_timestamp(tag) {
                stamps.push(ms);
                rest = after_open[close + 1..].trim_start();
            } else {
                break;
            }
        }
        let text = rest.trim();
        if !stamps.is_empty() && !text.is_empty() {
            for ms in stamps {
                entries.push((ms, text.to_owned()));
            }
        }
    }
    entries.sort_by_key(|(ms, _)| *ms);
    let mut out = Vec::with_capacity(entries.len());
    for (idx, (start_ms, text)) in entries.iter().enumerate() {
        let end_ms = entries
            .get(idx + 1)
            .map_or(start_ms.saturating_add(4000), |(next, _)| *next)
            .max(*start_ms);
        out.push(ParsedLyricLine {
            start_ms: *start_ms,
            end_ms,
            text: text.clone(),
            translation: None,
            romaji: None,
        });
    }
    out
}

fn lyric_field_text<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value
        .get(key)
        .and_then(|obj| obj.get("lyric"))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
}

fn is_lyric_placeholder(text: &str) -> bool {
    text.chars()
        .all(|ch| ch.is_whitespace() || matches!(ch, '/' | '／' | '\\' | '＼'))
}

/// 过滤歌词搜索候选：要求歌名严格一致，并在提供歌手或时长时校验一致，避免返回无关曲目。
pub fn filter_matching_lyric_ids(
    songs: &[CachedItem],
    title: &str,
    artist: &str,
    duration_ms: Option<u64>,
) -> Vec<String> {
    let want_title = normalize_match_text(title);
    if want_title.is_empty() {
        return Vec::new();
    }
    let want_artists = split_artist_tokens(artist);
    songs
        .iter()
        .filter(|song| {
            if normalize_match_text(&song.title) != want_title {
                return false;
            }
            if let Some(want_ms) = duration_ms {
                let Some(cand_ms) = song.duration_ms else {
                    return false;
                };
                if want_ms.abs_diff(cand_ms) > 3_000 {
                    return false;
                }
            }
            if !want_artists.is_empty() {
                let cand_artists = song
                    .artist
                    .as_deref()
                    .map(split_artist_tokens)
                    .unwrap_or_default();
                if cand_artists.is_empty()
                    || !want_artists.iter().any(|item| cand_artists.contains(item))
                {
                    return false;
                }
            }
            true
        })
        .map(|song| song.id.clone())
        .collect()
}

fn normalize_match_text(text: &str) -> String {
    text.trim()
        .to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn split_artist_tokens(raw: &str) -> Vec<String> {
    raw.split(['/', ',', '、', '&', ';', '，'])
        .map(normalize_match_text)
        .filter(|s| !s.is_empty())
        .collect()
}

/// 至少包含一行实质歌词正文才视为有效歌词，拦截纯音乐提示及仅含演职员/艺术家元信息的响应。
pub fn has_substantive_lyric_lines(lines: &[ParsedLyricLine]) -> bool {
    lines.iter().any(|line| !is_non_lyric_line(&line.text))
}

fn is_non_lyric_line(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed.is_empty()
        || trimmed.chars().all(|ch| {
            ch.is_whitespace()
                || ch.is_ascii_punctuation()
                || matches!(ch, '／' | '＼' | '—' | '·' | '•' | '～')
        })
    {
        return true;
    }
    if trimmed.starts_with('{') && trimmed.ends_with('}') && trimmed.contains("\"tx\"") {
        return true;
    }
    let compact: String = trimmed
        .to_lowercase()
        .chars()
        .filter(|ch| {
            !ch.is_whitespace()
                && !matches!(
                    ch,
                    ',' | '，' | '。' | '.' | '!' | '！' | '~' | '～' | '-' | '—'
                )
        })
        .collect();
    if matches!(
        compact.as_str(),
        "纯音乐请欣赏"
            | "纯音乐"
            | "此歌曲为没有填词的纯音乐请您欣赏"
            | "此歌曲为没有填词的纯音乐"
            | "没有填词的纯音乐"
            | "暂无歌词"
            | "无歌词"
            | "instrumental"
            | "puremusic"
            | "nolyrics"
    ) || compact.contains("没有填词的纯音乐")
        || compact.contains("纯音乐请欣赏")
        || compact.contains("纯音乐请您欣赏")
    {
        return true;
    }
    if let Some(colon_idx) = trimmed.find([':', '：']) {
        let raw_key = trimmed[..colon_idx].trim();
        if !raw_key.is_empty() && raw_key.chars().count() <= 24 {
            let key: String = raw_key
                .to_lowercase()
                .chars()
                .filter(|ch| {
                    !ch.is_whitespace()
                        && !matches!(ch, '【' | '】' | '[' | ']' | '(' | ')' | '（' | '）')
                })
                .collect();
            let parts: Vec<&str> = key
                .split(['/', '、', '&', '+', '·'])
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if !parts.is_empty() && parts.iter().all(|part| is_credit_label(part)) {
                return true;
            }
        }
    }
    false
}

fn is_credit_label(key: &str) -> bool {
    matches!(
        key,
        "作词"
            | "词"
            | "填词"
            | "作曲"
            | "曲"
            | "谱曲"
            | "编曲"
            | "编"
            | "词曲"
            | "作词作曲"
            | "作词作曲编曲"
            | "演唱"
            | "唱"
            | "歌手"
            | "原唱"
            | "翻唱"
            | "人声"
            | "艺人"
            | "艺术家"
            | "制作人"
            | "制作"
            | "监制"
            | "出品"
            | "发行"
            | "策划"
            | "统筹"
            | "混音"
            | "母带"
            | "录音"
            | "和声"
            | "吉他"
            | "贝斯"
            | "鼓"
            | "键盘"
            | "钢琴"
            | "弦乐"
            | "曲名"
            | "歌名"
            | "专辑"
            | "op"
            | "sp"
            | "by"
            | "lyric"
            | "lyrics"
            | "lyricist"
            | "words"
            | "composer"
            | "compose"
            | "music"
            | "arranger"
            | "arrangement"
            | "vocal"
            | "vocals"
            | "singer"
            | "artist"
            | "artists"
            | "producer"
            | "mixing"
            | "mixedby"
            | "mastering"
            | "masteredby"
    )
}

fn set_aux_text(target: &mut ParsedLyricLine, text: &str, is_translation: bool) {
    let text = text.trim();
    if text.is_empty() || is_lyric_placeholder(text) {
        return;
    }
    if is_translation {
        target.translation = Some(text.to_owned());
    } else {
        target.romaji = Some(text.to_owned());
    }
}

/// 按时间戳把翻译（`tlyric`）与罗马音（`romalrc`）对齐到原文歌词行；
/// 允许 80ms 以内的毫秒四舍五入偏差，行数完全一致且整体平移一致时做序列兜底。
fn align_auxiliary_lyrics(
    original: &mut [ParsedLyricLine],
    auxiliary: &[ParsedLyricLine],
    is_translation: bool,
) {
    if original.is_empty() || auxiliary.is_empty() {
        return;
    }
    let mut claimed = vec![false; original.len()];
    for source in auxiliary {
        let mut best: Option<(u32, usize)> = None;
        for (idx, target) in original.iter().enumerate() {
            if claimed[idx] {
                continue;
            }
            let diff = source.start_ms.abs_diff(target.start_ms);
            if diff <= 80 && best.is_none_or(|(best_diff, _)| diff < best_diff) {
                best = Some((diff, idx));
            }
        }
        if let Some((_, idx)) = best {
            claimed[idx] = true;
            set_aux_text(&mut original[idx], &source.text, is_translation);
        }
    }

    if original.len() == auxiliary.len() {
        let mut offsets: Vec<i64> = original
            .iter()
            .zip(auxiliary)
            .map(|(target, source)| i64::from(source.start_ms) - i64::from(target.start_ms))
            .collect();
        offsets.sort_unstable();
        let median = offsets[offsets.len() / 2];
        let consistent = offsets
            .iter()
            .filter(|offset| (**offset - median).abs() <= 250)
            .count();
        if consistent * 100 >= offsets.len() * 80 {
            for (target, source) in original.iter_mut().zip(auxiliary) {
                let already = if is_translation {
                    target.translation.is_some()
                } else {
                    target.romaji.is_some()
                };
                if !already
                    && (i64::from(source.start_ms) - median - i64::from(target.start_ms)).abs()
                        <= 300
                {
                    set_aux_text(target, &source.text, is_translation);
                }
            }
        }
    }
}

fn parse_lrc_timestamp(tag: &str) -> Option<u32> {
    let (min_s, sec_part) = tag.split_once(':')?;
    let mins: u32 = min_s.trim().parse().ok()?;
    let (sec_s, frac_s) = match sec_part.split_once(['.', ':']) {
        Some((s, f)) => (s, Some(f)),
        None => (sec_part, None),
    };
    let secs: u32 = sec_s.trim().parse().ok()?;
    let millis: u32 = match frac_s {
        None => 0,
        Some(f) if f.len() == 1 => f.parse::<u32>().ok()? * 100,
        Some(f) if f.len() == 2 => f.parse::<u32>().ok()? * 10,
        Some(f) => f.get(..3)?.parse::<u32>().ok()?,
    };
    mins.checked_mul(60_000)?
        .checked_add(secs.checked_mul(1000)?)?
        .checked_add(millis)
}

#[cfg(test)]
mod tests {
    use super::{
        HttpResp, HttpTransport, NeteaseClient, QrPollOutcome, extract_cookie, parse_lrc,
        upgrade_https,
    };

    struct MockTransport(Box<dyn Fn(&str) -> HttpResp>);

    impl HttpTransport for MockTransport {
        fn post_form(
            &self,
            url: &str,
            _headers: Vec<(String, String)>,
            body: Vec<u8>,
        ) -> Result<HttpResp, String> {
            let form = String::from_utf8(body).expect("utf8");
            assert!(form.starts_with("params="));
            assert!(form.contains("&encSecKey="));
            Ok((self.0)(url))
        }
    }

    #[test]
    fn parses_qr_login_and_extracts_music_u_cookie() {
        let transport = MockTransport(Box::new(|url| {
            assert!(url.contains("qrcode/client/login"));
            HttpResp {
                status: 200,
                headers: vec![
                    (
                        "set-cookie".to_owned(),
                        "MUSIC_U=secret_token_abc; Path=/; HttpOnly".to_owned(),
                    ),
                    ("set-cookie".to_owned(), "__csrf=csrf123; Path=/".to_owned()),
                ],
                body: r#"{"code":803,"message":"授权登陆成功"}"#.as_bytes().to_vec(),
            }
        }));
        let client = NeteaseClient::new(&transport, None, None, 1);
        let outcome = client.qr_check("unikey-1").expect("poll");
        assert_eq!(
            outcome,
            QrPollOutcome::Authorized {
                music_u: "secret_token_abc".to_owned(),
                csrf: Some("csrf123".to_owned()),
            }
        );
    }

    #[test]
    fn searches_songs_and_resolves_https_stream_url() {
        let transport = MockTransport(Box::new(|url| {
            if url.contains("cloudsearch") {
                HttpResp {
                    status: 200,
                    headers: Vec::new(),
                    body: r#"{"code":200,"result":{"songs":[{"id":186016,"name":"晴天","ar":[{"name":"周杰伦"}],"al":{"name":"叶惠美","picUrl":"http://p1.music.126.net/cover.jpg"},"dt":269000}]}}"#
                        .as_bytes()
                        .to_vec(),
                }
            } else {
                HttpResp {
                    status: 200,
                    headers: Vec::new(),
                    body: br#"{"code":200,"data":[{"id":186016,"url":"http://m701.music.126.net/song.flac","br":999000,"type":"flac","time":269000}]}"#.to_vec(),
                }
            }
        }));
        let client = NeteaseClient::new(&transport, Some("tok".to_owned()), None, 2);
        let songs = client.search_songs("晴天", 10).expect("search");
        assert_eq!(songs.len(), 1);
        assert_eq!(songs[0].id, "song:186016");
        assert_eq!(
            songs[0].cover_url.as_deref(),
            Some("https://p1.music.126.net/cover.jpg")
        );

        let stream = client
            .resolve_song_url("song:186016", "lossless")
            .expect("url");
        assert_eq!(stream.url, "https://m701.music.126.net/song.flac");
        assert_eq!(stream.format_hint.as_deref(), Some("flac"));
        assert_eq!(stream.bitrate_kbps, Some(999));
    }

    #[test]
    fn parses_standard_lrc_and_helpers() {
        let lines = parse_lrc("[ti:Test]\n[00:12.34]第一句\n[00:16.500]第二句\n");
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].start_ms, 12_340);
        assert_eq!(lines[0].end_ms, 16_500);
        assert_eq!(lines[0].text, "第一句");
        assert_eq!(upgrade_https("http://a.test/1"), "https://a.test/1");
        assert_eq!(
            extract_cookie(
                &[("Set-Cookie".to_owned(), "MUSIC_U=xyz; Path=/".to_owned())],
                "MUSIC_U"
            )
            .as_deref(),
            Some("xyz")
        );
    }

    #[test]
    fn fetches_and_aligns_translation_and_romaji_lyrics() {
        let transport = MockTransport(Box::new(|url| {
            assert!(url.contains("/weapi/song/lyric"));
            HttpResp {
                status: 200,
                headers: Vec::new(),
                body: serde_json::json!({
                    "code": 200,
                    "lrc": {
                        "lyric": "[00:01.00]作词：xx\n[00:10:00]もう隣にはいなかった\n[00:15:200]君が1番わかってるよね"
                    },
                    "tlyric": {
                        "lyric": "[00:01.00]//\n[00:10:02]你已经不在我身旁\n[00:15:20]你才是最清楚的吧"
                    },
                    "romalrc": {
                        "lyric": "[00:10.00]mou tonari ni wa inakatta\n[00:15.20]kimi ga ichiban wakatteru yo ne"
                    }
                })
                .to_string()
                .into_bytes(),
            }
        }));
        let client = NeteaseClient::new(&transport, None, None, 7);
        let lines = client.fetch_song_lyrics("song:12345").expect("lyrics");
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0].translation, None);
        assert_eq!(lines[1].text, "もう隣にはいなかった");
        assert_eq!(lines[1].start_ms, 10_000);
        assert_eq!(lines[2].start_ms, 15_200);
        assert_eq!(lines[1].translation.as_deref(), Some("你已经不在我身旁"));
        assert_eq!(
            lines[1].romaji.as_deref(),
            Some("mou tonari ni wa inakatta")
        );
        assert_eq!(lines[2].translation.as_deref(), Some("你才是最清楚的吧"));
    }

    #[test]
    fn playlist_tracks_fetches_remaining_track_ids_and_user_liked_ids_parses_list() {
        let transport = MockTransport(Box::new(|url| {
            let body = if url.contains("v6/playlist/detail") {
                serde_json::json!({
                    "code": 200,
                    "playlist": {
                        "tracks": [
                            {
                                "id": 101,
                                "name": "第一首",
                                "ar": [{"name": "歌手A"}],
                                "al": {"name": "专辑A", "picUrl": "http://example.com/a.jpg"},
                                "dt": 180000
                            }
                        ],
                        "trackIds": [{"id": 101}, {"id": 102}]
                    }
                })
            } else if url.contains("v3/song/detail") {
                serde_json::json!({
                    "code": 200,
                    "songs": [
                        {
                            "id": 102,
                            "name": "第102首",
                            "ar": [{"name": "歌手B"}],
                            "al": {"name": "专辑B", "picUrl": "https://example.com/b.jpg"},
                            "dt": 210000
                        }
                    ]
                })
            } else if url.contains("/weapi/song/like/get") {
                serde_json::json!({
                    "code": 200,
                    "ids": [101, 102, 999]
                })
            } else {
                panic!("unexpected url: {url}");
            };
            HttpResp {
                status: 200,
                headers: Vec::new(),
                body: body.to_string().into_bytes(),
            }
        }));
        let client = NeteaseClient::new(&transport, None, None, 7);
        let items = client.playlist_tracks("pl:888").expect("playlist tracks");
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].id, "song:101");
        assert_eq!(items[1].id, "song:102");
        assert_eq!(items[1].title, "第102首");

        let liked = client.user_liked_ids(42).expect("liked ids");
        assert_eq!(liked, vec![101, 102, 999]);
    }

    #[test]
    fn sync_like_uses_radio_like_with_csrf_and_falls_back_to_liked_playlist() {
        let transport = MockTransport(Box::new(|url| {
            assert!(
                url.contains("csrf_token=tok_csrf"),
                "应携带 csrf_token：{url}"
            );
            if url.contains("/weapi/radio/like") {
                HttpResp {
                    status: 200,
                    headers: Vec::new(),
                    body: br#"{"code":200}"#.to_vec(),
                }
            } else {
                panic!("unexpected url: {url}");
            }
        }));
        let client = NeteaseClient::new(
            &transport,
            Some("music_u_val".to_owned()),
            Some("tok_csrf".to_owned()),
            11,
        );
        client
            .sync_like("song:186016", true, Some(9001))
            .expect("normal radio/like should succeed");

        let fallback_transport = MockTransport(Box::new(|url| {
            if url.contains("/weapi/radio/like") {
                HttpResp {
                    status: 200,
                    headers: Vec::new(),
                    body: r#"{"code":524,"message":"当前环境异常"}"#.as_bytes().to_vec(),
                }
            } else if url.contains("/weapi/playlist/manipulate/tracks") {
                HttpResp {
                    status: 200,
                    headers: Vec::new(),
                    body: br#"{"code":200}"#.to_vec(),
                }
            } else {
                panic!("unexpected url: {url}");
            }
        }));
        let fallback_client = NeteaseClient::new(
            &fallback_transport,
            Some("music_u_val".to_owned()),
            Some("tok_csrf".to_owned()),
            12,
        );
        fallback_client
            .sync_like("song:186016", true, Some(9001))
            .expect("should fall back to playlist/manipulate/tracks on code 524");
        fallback_client
            .sync_like("song:2600000000", false, Some(9001))
            .expect("high 64-bit song id should prefer playlist/manipulate/tracks");
    }

    #[test]
    fn user_playlists_with_liked_detects_special_type_five() {
        let transport = MockTransport(Box::new(|url| {
            assert!(url.contains("/weapi/user/playlist"));
            HttpResp {
                status: 200,
                headers: Vec::new(),
                body: serde_json::json!({
                    "code": 200,
                    "playlist": [
                        {"id": 777, "name": "我喜欢的音乐", "trackCount": 12, "specialType": 5, "userId": 42},
                        {"id": 888, "name": "工作背景", "trackCount": 20, "specialType": 0, "userId": 42}
                    ]
                })
                .to_string()
                .into_bytes(),
            }
        }));
        let client = NeteaseClient::new(&transport, Some("tok".to_owned()), None, 3);
        let (items, liked_id) = client.user_playlists_with_liked(42).expect("playlists");
        assert_eq!(items.len(), 2);
        assert_eq!(liked_id, Some(777));
    }

    #[test]
    fn album_and_artist_detail_parse_metadata_and_tracks() {
        let transport = MockTransport(Box::new(|url| {
            let body = if url.contains("/weapi/v1/album/555") {
                serde_json::json!({
                    "code": 200,
                    "album": {
                        "id": 555,
                        "name": "Cosmetic",
                        "picUrl": "http://p1.music.126.net/alb.jpg",
                        "artist": {"id": 88, "name": "初星学園"}
                    },
                    "songs": [{
                        "id": 999,
                        "name": "Cosmetic",
                        "ar": [{"id": 88, "name": "初星学園"}],
                        "al": {"id": 555, "name": "Cosmetic", "picUrl": "http://p1.music.126.net/alb.jpg"},
                        "dt": 257000
                    }]
                })
            } else if url.contains("/weapi/v1/artist/88") {
                serde_json::json!({
                    "code": 200,
                    "artist": {
                        "id": 88,
                        "name": "初星学園",
                        "albumSize": 12,
                        "picUrl": "http://p1.music.126.net/art.jpg"
                    },
                    "hotSongs": [{
                        "id": 999,
                        "name": "Cosmetic",
                        "ar": [{"id": 88, "name": "初星学園"}],
                        "al": {"id": 555, "name": "Cosmetic", "picUrl": "http://p1.music.126.net/alb.jpg"},
                        "dt": 257000
                    }]
                })
            } else {
                panic!("unexpected url: {url}");
            };
            HttpResp {
                status: 200,
                headers: Vec::new(),
                body: body.to_string().into_bytes(),
            }
        }));
        let client = NeteaseClient::new(&transport, None, None, 9);
        let (album_meta, album_songs) = client.album_detail("alb:555").expect("album");
        let album_meta = album_meta.expect("album meta");
        assert_eq!(album_meta.title, "Cosmetic");
        assert_eq!(album_meta.artist_id.as_deref(), Some("art:88"));
        assert_eq!(album_songs.len(), 1);
        assert_eq!(album_songs[0].album_id.as_deref(), Some("alb:555"));
        assert_eq!(album_songs[0].artist_id.as_deref(), Some("art:88"));

        let (artist_meta, artist_songs) = client.artist_detail("art:88").expect("artist");
        let artist_meta = artist_meta.expect("artist meta");
        assert_eq!(artist_meta.title, "初星学園");
        assert_eq!(artist_meta.subtitle.as_deref(), Some("12 张专辑"));
        assert_eq!(artist_songs.len(), 1);
    }

    #[test]
    fn searches_artists_albums_playlists_and_preserves_multi_artist_links() {
        let step = std::sync::atomic::AtomicUsize::new(0);
        let transport = MockTransport(Box::new(move |url| {
            let idx = step.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let body = if url.contains("v3/song/detail") {
                serde_json::json!({
                    "code": 200,
                    "songs": [{
                        "id": 2001,
                        "name": "Fractured Skies",
                        "ar": [
                            {"id": 111, "name": "Flay!"},
                            {"id": 222, "name": "yoominel"}
                        ],
                        "al": {"id": 333, "name": "Fractured Skies", "picUrl": "http://p1.music.126.net/fs.jpg"},
                        "dt": 155000
                    }]
                })
            } else {
                match idx {
                    0 => serde_json::json!({
                        "code": 200,
                        "result": {
                            "artists": [{
                                "id": 34376942,
                                "name": "八木海莉",
                                "albumSize": 25,
                                "picUrl": "http://p1.music.126.net/yagi.jpg"
                            }]
                        }
                    }),
                    1 => serde_json::json!({
                        "code": 200,
                        "result": {
                            "albums": [{
                                "id": 55501,
                                "name": "all = one",
                                "size": 10,
                                "artist": {"id": 34376942, "name": "八木海莉"},
                                "picUrl": "http://p1.music.126.net/alb.jpg"
                            }]
                        }
                    }),
                    _ => serde_json::json!({
                        "code": 200,
                        "result": {
                            "playlists": [{
                                "id": 88801,
                                "name": "八木海莉精选",
                                "trackCount": 18,
                                "creator": {"nickname": "歌单君"},
                                "coverImgUrl": "http://p1.music.126.net/pl.jpg"
                            }]
                        }
                    }),
                }
            };
            HttpResp {
                status: 200,
                headers: Vec::new(),
                body: body.to_string().into_bytes(),
            }
        }));
        let client = NeteaseClient::new(&transport, None, None, 13);
        let artists = client.search_artists("八木海莉", 6).expect("artists");
        assert_eq!(artists.len(), 1);
        assert_eq!(artists[0].id, "art:34376942");
        assert_eq!(artists[0].subtitle.as_deref(), Some("25 张专辑"));

        let albums = client.search_albums("八木海莉", 6).expect("albums");
        assert_eq!(albums.len(), 1);
        assert_eq!(albums[0].id, "alb:55501");
        assert_eq!(albums[0].subtitle.as_deref(), Some("八木海莉 │ 10 首"));

        let playlists = client.search_playlists("八木海莉", 6).expect("playlists");
        assert_eq!(playlists.len(), 1);
        assert_eq!(playlists[0].id, "pl:88801");
        assert_eq!(playlists[0].subtitle.as_deref(), Some("歌单君 │ 18 首"));

        let song = client
            .song_detail("song:2001")
            .expect("song detail")
            .expect("song item");
        assert_eq!(song.album_id.as_deref(), Some("alb:333"));
        assert_eq!(
            song.artist_links,
            vec![
                ("Flay!".to_owned(), "art:111".to_owned()),
                ("yoominel".to_owned(), "art:222".to_owned()),
            ]
        );
    }

    #[test]
    fn fetches_cloud_disk_songs_and_falls_back_to_v0_url_for_private_uploads() {
        let transport = MockTransport(Box::new(|url| {
            let body = if url.contains("/weapi/v1/cloud/get") {
                serde_json::json!({
                    "code": 200,
                    "hasMore": false,
                    "data": [
                        {
                            "songId": 7001,
                            "songName": "Cloud Demo",
                            "artist": "Indie Artist",
                            "album": "Private Tape",
                            "fileName": "Cloud Demo.flac",
                            "simpleSong": {
                                "id": 7001,
                                "name": "Cloud Demo",
                                "ar": [{"id": 0, "name": null}],
                                "al": {"id": 0, "name": null, "picUrl": null},
                                "dt": 195000
                            }
                        },
                        {
                            "songId": 7002,
                            "songName": "Matched Cloud Track",
                            "simpleSong": {
                                "id": 7002,
                                "name": "Matched Cloud Track",
                                "ar": [{"id": 501, "name": "Matched Artist"}],
                                "al": {"id": 601, "name": "Matched Album", "picUrl": "http://p1.music.126.net/m.jpg"},
                                "dt": 240000
                            }
                        }
                    ]
                })
            } else if url.contains("player/url/v1") {
                serde_json::json!({
                    "code": 200,
                    "data": [{"id": 7001, "url": null}]
                })
            } else if url.contains("enhance/player/url") {
                serde_json::json!({
                    "code": 200,
                    "data": [{"id": 7001, "url": "http://m801.music.126.net/cloud-private.flac", "br": 999000, "type": "flac", "time": 195000}]
                })
            } else {
                panic!("unexpected url: {url}");
            };
            HttpResp {
                status: 200,
                headers: Vec::new(),
                body: body.to_string().into_bytes(),
            }
        }));
        let client = NeteaseClient::new(&transport, Some("tok".to_owned()), None, 17);
        let cloud = client.user_cloud_songs().expect("cloud songs");
        assert_eq!(cloud.len(), 2);
        assert_eq!(cloud[0].id, "song:7001");
        assert_eq!(cloud[0].title, "Cloud Demo");
        assert_eq!(cloud[0].artist.as_deref(), Some("Indie Artist"));
        assert_eq!(cloud[0].album.as_deref(), Some("Private Tape"));
        assert_eq!(cloud[1].album_id.as_deref(), Some("alb:601"));
        assert_eq!(cloud[1].artist_id.as_deref(), Some("art:501"));

        let stream = client
            .resolve_song_url("song:7001", "lossless")
            .expect("cloud fallback url");
        assert_eq!(stream.url, "https://m801.music.126.net/cloud-private.flac");
        assert_eq!(stream.format_hint.as_deref(), Some("flac"));
    }

    #[test]
    fn normalizes_cover_url_without_forcing_fixed_thumbnail_size() {
        assert_eq!(
            super::normalize_cover_url("http://p1.music.126.net/a.jpg"),
            "https://p1.music.126.net/a.jpg"
        );
        assert_eq!(
            super::normalize_cover_url("https://p2.music.126.net/b.jpg?param=300y300"),
            "https://p2.music.126.net/b.jpg"
        );
        assert_eq!(
            super::normalize_cover_url("http://p3.music.126.net/c.jpg?foo=1&param=200y200&bar=2"),
            "https://p3.music.126.net/c.jpg?foo=1&bar=2"
        );
    }

    #[test]
    fn account_profile_parses_normalized_avatar_url() {
        let transport = MockTransport(Box::new(|url| {
            assert!(url.contains("/weapi/w/nuser/account/get"));
            let body = serde_json::json!({
                "code": 200,
                "profile": {
                    "userId": 10086,
                    "nickname": "ReW1ND_T",
                    "avatarUrl": "http://p1.music.126.net/avatar/demo.jpg?param=180y180"
                }
            });
            HttpResp {
                status: 200,
                headers: Vec::new(),
                body: body.to_string().into_bytes(),
            }
        }));
        let client = NeteaseClient::new(&transport, Some("tok".to_owned()), None, 1);
        let profile = client
            .account_profile()
            .expect("profile ok")
            .expect("some profile");
        assert_eq!(profile.user_id, 10086);
        assert_eq!(profile.nickname, "ReW1ND_T");
        assert_eq!(
            profile.avatar_url.as_deref(),
            Some("https://p1.music.126.net/avatar/demo.jpg")
        );
        assert!(profile.avatar_checked);
    }

    #[test]
    fn lyrics_filter_rejects_mismatched_songs_and_credit_only_payloads() {
        let songs = vec![
            crate::state::CachedItem {
                id: "song:1".to_owned(),
                kind: crate::state::CachedKind::Track,
                title: "另一首歌".to_owned(),
                subtitle: None,
                artist: Some("平行四界Quadimension".to_owned()),
                artist_id: None,
                artist_links: Vec::new(),
                album: None,
                album_id: None,
                duration_ms: Some(170_000),
                cover_url: None,
            },
            crate::state::CachedItem {
                id: "song:2".to_owned(),
                kind: crate::state::CachedKind::Track,
                title: "荼蘼".to_owned(),
                subtitle: None,
                artist: Some("平行四界Quadimension".to_owned()),
                artist_id: None,
                artist_links: Vec::new(),
                album: Some("荼蘼".to_owned()),
                album_id: None,
                duration_ms: Some(170_500),
                cover_url: None,
            },
        ];
        assert_eq!(
            super::filter_matching_lyric_ids(&songs, "荼蘼", "平行四界Quadimension", Some(170_000)),
            vec!["song:2".to_owned()]
        );
        assert!(
            super::filter_matching_lyric_ids(
                &songs,
                "不存在的曲名",
                "平行四界Quadimension",
                Some(170_000)
            )
            .is_empty()
        );

        let credits_only =
            parse_lrc("[00:00.00]作词：某人\n[00:01.00]作曲：平行四界Quadimension\n");
        assert!(!super::has_substantive_lyric_lines(&credits_only));

        let transport = MockTransport(Box::new(|_| {
            let body = serde_json::json!({
                "code": 200,
                "nolyric": true,
                "lrc": { "lyric": "[00:00.00]纯音乐，请欣赏" }
            });
            HttpResp {
                status: 200,
                headers: Vec::new(),
                body: body.to_string().into_bytes(),
            }
        }));
        let client = NeteaseClient::new(&transport, None, None, 2);
        assert!(client.fetch_song_lyrics("song:999").expect("ok").is_empty());
    }
}
