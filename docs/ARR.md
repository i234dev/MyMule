# Using MyMule with Radarr, Sonarr, Lidarr, Readarr and Prowlarr

The *arr apps don't know about eD2K. They only talk to **indexers**
(Torznab) and **download clients** such as qBittorrent. MyMule speaks both:

- **Indexer**: `http://<mymule-host>:4711/torznab`, which searches the eD2K
  network.
- **Download client**: MyMule answers like qBittorrent on the same address
  and port, receives what the app chose and reports progress until the app
  imports the file.

Everything runs inside the MyMule daemon, only when `arr_support = true`,
and uses the same `api_listen` and `api_key` as the [HTTP API](API.md).
With it off, none of these endpoints exist.

If you already run the *arr apps, this adds the eD2K network as one more
source. It is most useful for what is hard to find on torrents: dubbed
versions, older films and series, rare releases. The apps don't need any
plugin: MyMule speaks the protocols they already know.

## What is supported

| Feature | Details |
|---|---|
| **Torznab indexer** (`/torznab/api`) | Movie, TV (season/episode), music, audio, book and general searches over all known eD2K servers; Newznab categories (Movies, TV, Audio, Books, PC, Other). Works in Prowlarr ("Generic Torznab") or directly in each app ("Torznab", custom). |
| **qBittorrent-compatible download client** (`/api/v2`) | Login, add (stand-in `.torrent`, plain `ed2k://` links or Hispashare eD2K magnets), categories, pause/resume, remove (with or without files), progress and save path until the app imports the file. |
| **Search in your language** | With `search_languages` (e.g. `es`, `it`, `fr`), searches also use the title in those languages, looked up on Wikidata from the IMDb/TMDB/TVDB id. Off by default. |
| **Cleaner results** | Results nobody shares are left out; server prefixes such as `[kad example.org]` are removed; short language tags (`Spa`, `ESP-ING`, `[ita, eng]`...) get the full name added so the apps detect the language. Files keep their real name. |
| **Safe by default** | Same address and `api_key` as the HTTP API, only on this computer unless you change `api_listen`. Download links in the results are signed for their own file and don't contain the `api_key`. Changes (add, remove, pause) need POST. Removing with files only deletes inside `download_dir`. |

## 1. Turn it on and make MyMule reachable from the apps

This support is off by default. In `mymule.conf`, set:

```ini
arr_support = true
```

Then choose where the API listens:

- Apps on **the same computer** (not in Docker): keep the default,
  `api_listen = 127.0.0.1:4711`.
- Apps in **Docker** or on **another computer**: set
  `api_listen = 0.0.0.0:4711`, so it listens on your local network. Only do
  this on a network you trust, and never forward port 4711 in your router.
- MyMule itself in **Docker** (the official image): nothing to change,
  it already listens on `0.0.0.0:4711` inside the container. Turn the
  *arr support on with `MYMULE_ARR_SUPPORT=true` and use
  `docker exec mymule grep api_key /config/mymule.conf` to see the key.

Restart the daemon (`mymule stop`, `mymule start`) and copy `api_key` from
`mymule.conf`. In the steps below, `<mymule-host>` is:

| Where the app runs | `<mymule-host>` |
|---|---|
| Same computer | `127.0.0.1` |
| Docker on the same computer | `host.docker.internal` (Docker Desktop) or the computer's LAN IP |
| Another computer | the LAN IP of the computer running MyMule, e.g. `192.168.0.50` |

## 2. Add MyMule as an indexer

**In Prowlarr** (it then syncs to all your apps): *Indexers* → *Add
Indexer* → **Generic Torznab**:

- URL: `http://<mymule-host>:4711/torznab`
- API Path: `/api`
- API Key: your `api_key`

**Or directly in Radarr/Sonarr/Lidarr/Readarr**: *Settings* → *Indexers*
→ *+* → **Torznab** (Custom) with the same URL, API Path and API Key.

Click *Test*. The test search returns one item named "MyMule indexer test";
that is expected, because the eD2K network has no "latest releases" feed.
Real results come back when the app searches for a specific title.

## 3. Add MyMule as a download client

In each app: *Settings* → *Download Clients* → *+* → **qBittorrent**:

| Field | Value |
|---|---|
| Host | `<mymule-host>` |
| Port | `4711` |
| Use SSL | off |
| Username | anything, e.g. `mymule` |
| Password | your `api_key` |
| Category | `radarr`, `tv-sonarr`, `lidarr`... (one per app) |

Click *Test*, then *Save*.

Leave *Initial State* on *Start*. MyMule doesn't seed, so ratio and seeding
time limits have no effect.

### Optional Hispashare indexer

This feature is off by default, including on existing Radarr/Sonarr setups.
Set `arr_support = true` and `arr_hispashare = true` in mymule.conf, then
restart MyMule. In Docker set `MYMULE_ARR_SUPPORT=true` and
`MYMULE_ARR_HISPASHARE=true` and recreate the container.

Keep MyMule as the qBittorrent download client above, with URL Base empty.
Add [hispashare-torznab](https://github.com/ahhhv/hispashare-torznab)
as a separate Generic Torznab indexer in Prowlarr or directly in Sonarr
or Radarr. You can keep MyMule's indexer enabled alongside it.

- Use the address of the running indexer, e.g. `http://hispashare-torznab:9118`
  on a shared Docker network, API Path `/api` and its own `TORZNAB_APIKEY`.
  Only the indexer needs your Hispashare token.
- MyMule accepts both aMuTorrent and Mularr formats. Pick one endpoint.
  Use `/amutorrent/api` or `/mularr/api` to override the indexer's default.
- In Sonarr or Radarr, grab a test result from this indexer and check the
  queue. If you have other download clients, make sure the grab goes to
  MyMule. The indexer's ID stays with the download across restarts.

These magnets describe individual eD2K files. MyMule has no BitTorrent
transport and does not query Hispashare itself.

## 4. Paths: where the app finds the finished file

When a download finishes, MyMule moves it to `download_dir` (by default,
`downloads` next to the executable) and tells the app the full path. The
app must see that folder **at the same path**:

- **Same computer, no Docker**: nothing to do.
- **Docker or another computer**: share or mount MyMule's `download_dir`
  into the app, and add a **Remote Path Mapping** in the app (*Settings* →
  *Download Clients* → *Remote Path Mappings*). Example:
  - Host: `<mymule-host>`
  - Remote Path: `C:\MyMule\downloads\` (as MyMule reports it)
  - Local Path: `/downloads/` (as the app sees it)

## 5. Optional: search in your language

Radarr and Sonarr search by the original or English title, but many files
on eD2K are named in the uploader's language ("La película de ejemplo"
rather than "The Example Movie"). With `arr_support` on,
add the language codes
you want to `mymule.conf` and restart the daemon:

```ini
search_languages = es        # or several: es, fr, it
```

MyMule then offers the apps searches by IMDb/TMDB/TVDB id, looks up the
title in those languages on [Wikidata](https://www.wikidata.org) and runs
one eD2K search per title, merging the results. Only the id of the movie or
show is sent to Wikidata; lookups are cached while the daemon runs. Each
extra title adds a few seconds to the search. Wikidata uses the official
title of each language's Wikipedia, so a movie released under its English
title in your country keeps that title.

In the app, also set the language you want in the quality profile
(*Settings* → *Profiles*), so it prefers releases in that language.

## 6. Finished downloads: shared for a week, then moved

After importing a download, the apps leave it in the client while it is
still "seeding", and remove it (moving the file, or deleting the original
next to their copy) once it reached its seeding goal. MyMule tells them
that goal:

- **Shared** (`share_downloads = true`, the default): a finished download
  stays shared with other eD2K users for `arr_share_days` days (7 by
  default), so it keeps helping the network; then the app removes it from
  the download folder and keeps its copy in the library. Set
  `arr_share_days = 0` to keep sharing until you remove it yourself (the
  original and the app's copy both stay).
- **Not shared** (`share_downloads = false`): there is nothing to wait
  for, so the app moves the file into the library right away.

MyMule keeps showing a finished download to the app across restarts until
the app removes it (for 30 days at most), so a restart does not leave
files that were never imported.

## How it works

- A search in the app becomes an eD2K search on **all known servers**,
  which takes about 6 to 10 seconds per search.
- **TV episodes**: Sonarr's season/episode is matched against names like
  `S01E02`, `s01.e02` or `1x02`; season packs against `S01`, `Season 1`,
  `Temporada 1`.
- **"Seeders"** in the app means eD2K sources with the complete file.
  Results that nobody shares (0 sources) are left out.
- **Titles** are tidied up for the apps, which expect torrent-style
  names: server prefixes such as `[kad example.org]` are removed, and
  short language tags (`Spa`, `ESP`, `[spa, eng]`, `Ita`...) get the full
  name appended (`SPANISH`, `ENGLISH`, `ITALIAN`...) so the apps detect the
  language. The downloaded file keeps its real name.
- When the app grabs a result, it downloads a small stand-in `.torrent`
  from MyMule and sends it to the "qBittorrent" client, which is MyMule
  again. The stand-in contains the ed2k link and is useless to any real
  BitTorrent client. You can also send plain `ed2k://` links through the
  qBittorrent API (field `urls`).
- When the app removes a download, MyMule cancels it. If the app asks to
  delete the files, MyMule only deletes files inside `download_dir`.
- Categories are stored in `arr.json` next to the executable.

## Limitations

- Results depend on what people share on eD2K, and names are less
  standardised than in other networks, so the apps may reject releases
  they can't parse. The apps' own release profiles and quality settings
  still apply.
- Some servers also return results found on the Kad network, with names
  starting with `[kad ...]` (the prefix is removed in the app). Their
  sources come from Kad, which MyMule uses by default (`kad = true`).
  Searches from the apps ask Kad too, so they take about 15 seconds.
- Downloads can take a while to start: peers serve uploads in queues
  (see `mymule top`). HighID (an open port, see [HighID](CONFIG.md#highid)) helps a lot.
- One file per download (eD2K links are single files).

Only download content you have the right to.
