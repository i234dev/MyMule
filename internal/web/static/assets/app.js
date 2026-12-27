"use strict";
// MyMule web interface. Plain JavaScript on top of the REST API (/api/v1).
// Text from the network (file names...) is only ever set with
// textContent, never as HTML.

// ---------- Translations ----------
const STRINGS = {
  en: {
    "login.label": "API key",
    "login.hint": "It is the api_key line in mymule.conf, next to the program.",
    "login.submit": "Log in",
    "login.wrong": "Wrong key.",
    "logout": "Log out",
    "tab.downloads": "Downloads", "tab.search": "Search", "tab.sharing": "Sharing", "tab.media": "Movies & series",
    "media.placeholder": "Title of a movie or series",
    "media.searching": "Looking it up…",
    "media.none": "Nothing found. Try the original title or fewer words.",
    "media.back": "← Back to results",
    "media.movie": "Movie", "media.series": "Series",
    "media.season": "Season", "media.episode": "Episode", "media.all": "all",
    "media.pickseason": "Choose a season (and an episode, or leave it empty for the whole season).",
    "media.finding": "Searching eD2K for: {q}. This takes about 10 seconds.",
    "media.nofiles": "No files found for this one on eD2K right now.",
    "media.summary": "{n} files",
    "media.ep": "Episode {n}",
    "media.epnone": "No good file for this episode yet",
    "media.seasonsummary": "Best file for {have} of {n} episodes",
    "media.allfiles": "All files",
    "media.byepisode": "Best per episode",
    "media.dlall": "Download {n} episodes",
    "media.dlalldone": "Added {n} episodes to the downloads",
    "media.showhidden": "Show {n} hidden",
    "media.hidehidden": "Hide {n} hidden",
    "media.best": "recommended",
    "media.guess": "{l} (by title)",
    "media.subs": "subtitles",
    "media.why.no sources": "no sources",
    "media.why.sources outside eD2K (Kad/torrent/usenet)": "only found on Kad/torrent: may not download",
    "media.why.cam or screener copy": "cam or screener copy",
    "media.why.bigger than the maximum size": "too big",
    "media.why.out before its release: fake": "fake: it is not out yet",
    "set.search": "Choosing files for movies and series",
    "set.searchhint": "How the files found for a movie or series are sorted and which ones are recommended.",
    "set.langs": "Audio languages, best first",
    "set.langshint": "Language codes separated by commas: es (Spanish), es-419 (Latin American Spanish), en, fr, de, it, ca, pt… Empty = your browser's language.",
    "set.subs": "Original version with subtitles is fine too",
    "set.res": "Preferred resolution",
    "set.maxsize": "Maximum size (GB, 0 = no limit)",
    "set.nocam": "Hide cam and screener copies",
    "media.wholeseason": "Whole season",
    "media.seasonn": "Season {n}",
    "media.episodes": "{n} episodes",
    "want.list": "Wish list",
    "media.rights": "Only for content you have the right to download and share: TV programmes and films whose rights you hold or have permission for, public domain works, Creative Commons and the like. You are responsible for what you download.",
    "want.rights": "Only add titles you have the right to download and share (your own TV recordings, public domain or freely licensed works, content you have permission for).",
    "want.hint": "Movies and episodes MyMule looks for by itself, and downloads when a file good enough for your preferences shows up.",
    "want.empty": "Nothing yet. Open a movie or series and press \"Add to wish list\".",
    "want.add": "♡ Add to wish list",
    "want.added": "♥ In your wish list",
    "want.addedmsg": "Added to the wish list: MyMule will look for it and download it when it finds a good file.",
    "want.notout.digital": "Out on digital on {d}. Until then there are only cinema copies: add it to the wish list and MyMule will look for it from that day.",
    "want.notout.disc": "Out on disc on {d}. Until then there are only cinema copies: add it to the wish list and MyMule will look for it from that day.",
    "want.notout.estimated": "Probably out at home around {d} (from its cinema release). Add it to the wish list and MyMule will look for it from then.",
    "want.notout.aired": "Airs on {d}. Add it to the wish list and MyMule will look for it from then.",
    "want.notout.undated": "Not aired yet, with no date. Add it to the wish list and MyMule will look for it once it airs.",
    "want.waits.digital": "Waiting: out on digital on {d}",
    "want.waits.disc": "Waiting: out on disc on {d}",
    "want.waits.estimated": "Waiting: probably out at home around {d}",
    "want.waits.aired": "Waiting: airs on {d}",
    "want.waits.undated": "Waiting: no air date yet",
    "want.pending": "Will be searched for in a few minutes",
    "want.searched": "Searched {n} times, last on {d}: nothing good enough yet",
    "want.downloading": "Found, downloading: {f}",
    "want.done": "Downloaded: {f}",
    "want.addedseason": "Added to the wish list: MyMule gets every episode of season {n}, the best file of each, and keeps looking for the ones it can't find yet.",
    "season.status": "{done} of {total} downloaded · {dl} downloading · {missing} aired, still looking",
    "season.done": "All {total} episodes downloaded",
    "want.searchnow": "Search now", "want.remove": "Remove",
    "want.waits.manual": "Waiting: will be searched for from {d} (your date)",
    "want.date": "Date…", "want.datehint": "Choose the day to start searching for it",
    "want.save": "Save", "want.cancel": "Cancel", "want.dateauto": "When it comes out",
    "want.searching": "It will be searched for in a moment.",
    "follow.btn": "★ Follow the series from season {s}",
    "follow.on": "★ Following this series",
    "follow.added": "Following: MyMule gets every episode from season {s} on, those already aired and those to come.",
    "follow.title": "{t} · following from season {s}",
    "follow.status": "{done} downloaded · {dl} downloading · {missing} aired, still looking · {next}",
    "follow.next": "next: S{s}E{e} on {d}",
    "follow.nonext": "no new episode announced",
    "follow.listing": "Getting the list of episodes…",
    "notes.fake": "⚠ fake? {f} of {n} say so",
    "notes.rating": "★ {r} ({n} votes)", "notes.rating1": "★ {r} (1 vote)",
    "notes.comments": "What users say:",
    "srv.title": "Servers", "srv.close": "Close",
    "srv.hint": "The server you are connected to. Global searches and sources use all of them anyway.",
    "srv.auto": "Server choice: automatic (the best one available)",
    "srv.prefis": "Always use: {s}",
    "srv.backauto": "Back to automatic", "srv.update": "Update list",
    "srv.name": "Server", "srv.users": "Users", "srv.files": "Files",
    "srv.connected": "connected", "srv.connect": "Connect",
    "srv.prefer": "Always use", "srv.unprefer": "Don't always use",
    "srv.preferhint": "Connect to this server every time MyMule starts",
    "srv.fails": "{n} failed attempts",
    "srv.connecting": "Connecting to {s}…",
    "srv.prefsaved": "Saved: MyMule will always use this server (others only if it doesn't answer).",
    "srv.autosaved": "Saved: MyMule will choose the server.",
    "srv.updating": "Downloading the server list…",
    "srv.updated": "{n} servers ({new} new).",
    "tab.stats": "Statistics",
    "stats.speed": "Speed", "stats.day": "24 hours", "stats.month": "30 days",
    "stats.daily": "Transferred each day (last 30 days)",
    "stats.down": "Download", "stats.up": "Upload",
    "stats.today": "Today", "stats.last30": "Last 30 days", "stats.alltime": "Since {d}",
    "stats.empty": "The charts fill in after MyMule has run for a few minutes.",
    "tab.settings": "Settings",
    "set.library": "Movie and series library",
    "set.libhint": "Movies and episodes you download from the Movies & series tab can be renamed, and moved to their own folders, when they finish.",
    "set.organize": "Organize movies and series",
    "set.liboff": "Off: downloads stay in the downloads folder with their original names.",
    "set.moviesdir": "Movies folder", "set.seriesdir": "Series folder",
    "set.dirhint": "A folder on the computer where MyMule runs; it is created if it doesn't exist. Leave it empty to rename the files inside the downloads folder.",
    "media.saveas": "When it finishes it will be saved as {path}",
    "media.renameas": "When it finishes it will be renamed {path} (in the downloads folder)",
    "media.noorganize": "It will keep its name: turn on \"Organize movies and series\" in Settings to rename it.",
    "set.movietmpl": "Movie file name", "set.seriestmpl": "Episode file name",
    "set.example": "Example:", "set.custom": "Custom…",
    "set.tags": "Tags:", "set.tagshint": "\"/\" makes a folder; {season:2} adds a leading zero (01).",
    "set.titlelang": "Title in the file name", "set.titlelocal": "In your language", "set.titleorig": "Original title",
    "set.share": "Share the movie and series folders (with their subfolders)",
    "cat.title": "Categories",
    "cat.hint": "Folders for downloads that are not movies or episodes (music, books, software...). Choose one when you add a download; when it finishes, the file is moved there.",
    "cat.add": "Add a category", "cat.name": "Name", "cat.dir": "Folder, e.g. /data/music",
    "cat.share": "Share", "cat.remove": "Remove", "cat.pick": "Category",
    "cat.none": "No category", "cat.btn": "Category",
    "cat.hintbtn": "Where the file goes when it finishes. Click to change.",
    "upd.chip": "MyMule {v} is out",
    "upd.hint": "A new version (you have {cur}). Click to see what is new and how to update.",
    "upd.install": "Update to {v}",
    "upd.confirm": "Install this update? MyMule will save its progress and restart.",
    "upd.step.downloading": "Downloading MyMule {v}…",
    "upd.step.installing": "Installing MyMule {v}…",
    "upd.step.restarting": "Restarting MyMule…",
    "upd.step.failed": "Update failed: {error}",
    "set.save": "Save", "set.saved": "Saved.",
    "adv.title": "Advanced settings (mymule.conf)",
    "adv.hint": "Everything in mymule.conf: ports, folders, speeds… Changes are written to the file and take effect when MyMule restarts.",
    "adv.show": "Show advanced settings", "adv.hide": "Hide advanced settings",
    "adv.saved": "Saved in mymule.conf. Restart MyMule to apply the changes.",
    "adv.nochange": "Nothing changed.",
    "adv.locked": "Change it in mymule.conf itself (it decides who can reach MyMule).",
    "adv.env": "Set by the environment variable {v}: the file's value is not used while it is set.",
    "adv.default": "Default: {v}", "adv.file": "File: {f}",
    "adv.g.net": "Network", "adv.g.dirs": "Folders and sharing", "adv.g.speed": "Speed and slots",
    "adv.g.other": "Other", "adv.g.access": "Access to MyMule (only in mymule.conf)",
    "adv.g.notify": "Notifications and media server",
    "adv.secretset": "Set (hidden). Type to replace it.",
    "adv.secretnone": "Not set",
    "key.notify_urls": "Send notifications to",
    "key.schedule_from": "Speed schedule: from (HH:MM)", "key.schedule_to": "Speed schedule: to (HH:MM)",
    "key.schedule_upload_limit": "Upload limit during the schedule (KB/s)", "key.schedule_download_limit": "Download limit during the schedule (KB/s)", "key.notify_on": "Notify about",
    "key.media_server": "Media server", "key.media_server_url": "Media server address", "key.media_server_token": "Media server API key or token",
    "ms.none": "None",
    "notify.test": "Test", "notify.testing": "Sending a test…",
    "notify.failed": "failed (the reason is in the MyMule log)",
    "notify.result": "Notifications: {n} · Media server: {m}. (The test uses the settings MyMule started with.)",
    "adv.router": "Router", "adv.router.off": "MyMule does not open the ports (upnp = false): forward them by hand.",
    "adv.router.open": "Opened with {m}: {p}.", "adv.router.fail": "Could not open the ports automatically: {e}. Forward them by hand for HighID.",
    "adv.router.trying": "Trying UPnP / NAT-PMP…",
    "router.ok": "Router · {m}", "router.bad": "Router: ports by hand", "router.trying": "Router…",
    "key.port": "TCP port", "key.kad": "Kad network", "key.ed3k": "ed3k network", "key.ed3k_fetch_nodes": "Get ed3k nodes from emule-qt.org when too few are known", "key.ed3k_user_hash": "eD2K user hash that tells you speak ed3k (loses credits once)", "key.kad_port": "Kad UDP port", "key.kad_nodes_url": "Kad nodes.dat URL",
    "key.upnp": "Open the ports on the router (UPnP / NAT-PMP)", "key.ip_filter_url": "IP filter list URL",
    "key.emule_security_only": "Only use servers from eMule Security",
    "key.server": "Server (ip:port, empty = automatic)", "key.nick": "Nickname", "key.temp_dir": "Folder for partial downloads",
    "key.download_dir": "Folder for completed downloads", "key.max_conns": "Maximum connections",
    "key.obfuscation": "Protocol obfuscation", "key.sharing": "Share files", "key.share_downloads": "Share the downloads folder",
    "key.shared_dirs": "More shared folders (separated by ;)", "key.upload_slots": "Upload slots",
    "key.upload_limit": "Upload limit (KB/s, 0 = none)", "key.download_limit": "Download limit (KB/s, 0 = none)",
    "key.api_listen": "API and web address", "key.api_key": "API key", "key.api_hosts": "Extra host names",
    "key.network_hosts": "Allowed network folder hosts", "key.web_ui": "Web interface",
    "key.folder_roots": "Where folders for downloads may be",
    "key.tmdb_api_key": "TMDB key", "key.arr_support": "Radarr/Sonarr support", "key.search_languages": "Extra search languages",
    "key.arr_hispashare": "Accept Hispashare magnets (requires Radarr/Sonarr support)",
    "key.arr_share_days": "Days Radarr/Sonarr downloads stay shared",
    "obf.true": "When the other side supports it", "obf.required": "Always (fewer sources)", "obf.false": "Never",
    "add.placeholder": "Paste ed2k:// or ed3k: links here",
    "add.submit": "Add",
    "add.done": "Added: {n}",
    "dl.clear": "Clear finished",
    "dl.summary": "{n} downloads · {active} active",
    "dl.empty": "No downloads. Search for something or paste an ed2k:// link.",
    "dl.pause": "Pause", "dl.resume": "Resume", "dl.cancel": "Cancel", "dl.remove": "Remove",
    "dl.rate": "Rate", "dl.rated": "★ {r}: {l}",
    "rate.title": "Rate this file", "rate.label": "Rating", "rate.comment": "Comment (optional)",
    "rate.hint": "Your rating and comment are published in Kad, as eMule does, so other users can tell good files from fakes.",
    "rate.5": "Excellent", "rate.4": "Good", "rate.3": "Fair", "rate.2": "Poor", "rate.1": "Fake or corrupt",
    "rate.save": "Rate", "rate.cancel": "Cancel", "rate.remove": "Remove my rating",
    "rate.saved": "Rating saved and published in Kad.", "rate.savedlater": "Rating saved; it will be published in Kad when Kad is connected.",
    "add.file": "Collection…", "add.filehint": "Add every file of an eMule collection (.emulecollection) or a text file with ed2k links",
    "add.collection": "Collection “{c}”",
    "prio.normal": "Priority: normal", "prio.high": "Priority: high", "prio.low": "Priority: low",
    "prio.hint": "Downloads with a higher priority get sources first. Click to change.",
    "dl.preview": "In order", "dl.previewon": "In order: on",
    "dl.previewhint": "Download the start and the end of the file first, then the rest in order, so ▶ Play can play it while it downloads.",
    "dl.save": "⬇ Save", "dl.savehint": "Download the file from MyMule to this device.",
    "dl.watch": "▶ Play", "dl.watchhint": "Play what is already downloaded, here in the browser or in VLC.",
    "watch.partial": "Only the part downloaded and checked plays: {a} of {b} from the start. If it stops, wait for more to download (“In order” gets it in order).",
    "watch.cantplay": "Your browser cannot play this format (AVI and some MKV files, for example). Open it in VLC with the address below.",
    "watch.vlc": "To open it in VLC (Media → Open Network Stream) or another player:",
    "watch.copy": "Copy", "watch.copied": "Copied", "watch.close": "Close",
    "state.downloading": "downloading", "state.queued": "queued", "state.stalled": "waiting for sources",
    "state.paused": "paused", "state.finished": "finished",
    "meta.sources": "{n} sources", "meta.from": "from {n}", "meta.queue": "queued at {n}", "meta.rank": "best place #{n}",
    "meta.eta": "{t} left",
    "confirm.cancel": "Cancel this download? The partial data is deleted.",
    "confirm.remove": "Remove this finished download from the list? The file stays on disk.",
    "confirm.no": "Keep it",
    "search.placeholder": "What are you looking for?",
    "search.type": "Type", "search.min": "Min. MB", "search.max": "Max. MB", "search.ext": "Extension",
    "search.submit": "Search",
    "search.running": "Searching all servers… this takes about 10 seconds.",
    "search.none": "Nothing found. Try other words or fewer filters.",
    "type.any": "Any", "type.video": "Video", "type.audio": "Audio", "type.doc": "Documents",
    "type.program": "Programs", "type.archive": "Archives", "type.cdimage": "CD/DVD images", "type.image": "Images",
    "results.summary": "{n} results",
    "results.filter": "Filter results",
    "results.get": "Download selected",
    "results.getn": "Download selected ({n})",
    "results.have": "in downloads",
    "results.download": "Download",
    "col.name": "Name", "col.size": "Size", "col.sources": "Sources",
    "share.files": "Shared files", "share.upload": "Upload", "share.slots": "Upload slots",
    "share.uploading": "Uploading now",
    "share.partial": "{n} partial", "share.hashing": "hashing {f} ({p}%)", "share.tohash": "{n} to hash",
    "share.total": "{s} sent since MyMule started", "share.limit": "limit {s}/s", "share.nolimit": "no limit",
    "share.alltime": "All time", "share.since": "↓ {d} downloaded · since {t}",
    "share.queue": "{n} waiting in queue", "share.none": "Nobody is downloading from you right now.",
    "share.off": "Sharing is off (sharing = false in mymule.conf).",
    "share.list": "What you share ({n})", "share.filter": "Filter by name or folder",
    "share.byname": "By name", "share.byuploaded": "Most uploaded", "share.bysize": "Largest", "share.bypartial": "Partial first",
    "share.complete": "Complete", "share.partialparts": "Downloading · shares {h} of {p} parts",
    "share.downloading": "downloading", "share.sent": "↑ {s} uploaded since MyMule started",
    "share.copylink": "Copy link", "share.copied": "Copied",
    "share.more": "Showing {a} of {b}: filter to find the rest.", "share.nomatch": "No shared file matches.",
    "share.empty": "You share nothing yet: finished downloads and the folders in shared_dirs are shared.",
    "server.none": "not connected", "server.high": "HighID", "server.low": "LowID",
    "kad.connecting": "Kad: connecting", "kad.open": "Kad", "kad.contacts": "contacts",
    "kad.fwhint": "Firewalled: other users cannot connect to you directly. Forward the TCP and Kad UDP ports in your router.",
    "kad.buddy": "Firewalled, reached through another Kad node (buddy).",
    "kad.callback": "TCP firewalled, reached by callbacks over UDP.",
    "kad.openhint": "Other users can reach you.",
    "kad.udphint": "Other Kad nodes cannot reach your Kad port: forward it (UDP) in your router.",
    "kad.error": "Kad: not running",
    "ed3k.error": "ed3k: not running", "ed3k.searching": "ed3k: looking for nodes", "ed3k.nodes": "nodes",
    "ed3k.openhint": "Other users can reach you.", "ed3k.closedhint": "Other users cannot reach you directly: forward the TCP port number as UDP too in your router.",
    "ed3k.newhint": "ed3k is new: it joins through other users who have it, or an ed3k:node link pasted where links are added.",
    "ed3k.shared": "{n} files shared on ed3k", "ed3k.tohash": "{n} to be read for it", "ed3k.moved": "sent {s}, received {r}",
    "server.lowhint": "LowID: other users can't connect to you. Forward the port in your router.",
    "err.network": "Can't reach MyMule. Is it running?",
    "lang.switch": "View in English",
    "disk.low": "Disk nearly full: downloads stopped ({s} free)",
    "disk.lowhint": "Partial downloads' disk has less than 512 MB free. Downloads go on by themselves when there is 1 GB free: delete or move something.",
    "bk.title": "Backup",
    "bk.hint": "Settings, your identity on the network, credits, statistics, wish list, ratings, library and servers in one file (not partial downloads). It is encrypted with the password you choose here.",
    "bk.pw": "Password for this backup",
    "bk.pwhint": "At least 8 characters. It is not kept anywhere: without it the backup cannot be opened or restored. Nobody can read or change the backup without it.",
    "bk.make": "Download a backup",
    "bk.restore": "Restore a backup",
    "bk.file": "Backup file",
    "bk.rpw": "Its password",
    "bk.restorehint": "MyMule restarts to put it in place. Who can reach the web interface, its key and the folders it may use stay as they are; to restore everything (moving MyMule to another computer), run mymule restore there.",
    "bk.restorebtn": "Restore",
    "bk.short": "The password must be at least 8 characters.",
    "bk.made": "Backup downloaded. Keep the password: without it, it cannot be restored.",
    "bk.need": "Choose the backup file and type its password.",
    "bk.confirm": "Restore this backup? MyMule restarts and its data is replaced by the backup's.",
    "bk.done": "Restored ({n} files, {s} settings). MyMule is restarting…",
  },
  es: {
    "login.label": "Clave de la API",
    "login.hint": "Es la línea api_key de mymule.conf, junto al programa.",
    "login.submit": "Entrar",
    "login.wrong": "Clave incorrecta.",
    "logout": "Salir",
    "tab.downloads": "Descargas", "tab.search": "Buscar", "tab.sharing": "Compartir", "tab.media": "Películas y series",
    "media.placeholder": "Título de una película o serie",
    "media.searching": "Buscando…",
    "media.none": "No se ha encontrado nada. Prueba con el título original o con menos palabras.",
    "media.back": "← Volver a los resultados",
    "media.movie": "Película", "media.series": "Serie",
    "media.season": "Temporada", "media.episode": "Episodio", "media.all": "todos",
    "media.pickseason": "Elige una temporada (y un episodio, o déjalo vacío para la temporada entera).",
    "media.finding": "Buscando en eD2K: {q}. Tarda unos 10 segundos.",
    "media.nofiles": "Ahora mismo no hay ficheros de esto en eD2K.",
    "media.summary": "{n} ficheros",
    "media.ep": "Episodio {n}",
    "media.epnone": "Aún no hay un buen fichero de este episodio",
    "media.seasonsummary": "Mejor fichero de {have} de {n} episodios",
    "media.allfiles": "Todos los ficheros",
    "media.byepisode": "Mejor por episodio",
    "media.dlall": "Descargar {n} episodios",
    "media.dlalldone": "Añadidos {n} episodios a las descargas",
    "media.showhidden": "Mostrar {n} ocultos",
    "media.hidehidden": "Ocultar {n} ocultos",
    "media.best": "recomendado",
    "media.guess": "{l} (por el título)",
    "media.subs": "subtítulos",
    "media.why.no sources": "sin fuentes",
    "media.why.sources outside eD2K (Kad/torrent/usenet)": "solo está en Kad/torrent: puede que no baje",
    "media.why.cam or screener copy": "copia de cine (CAM) o screener",
    "media.why.bigger than the maximum size": "demasiado grande",
    "media.why.out before its release: fake": "fake: aún no ha salido",
    "set.search": "Elegir ficheros de películas y series",
    "set.searchhint": "Cómo se ordenan los ficheros encontrados para una película o serie y cuáles se recomiendan.",
    "set.langs": "Idiomas del audio, por orden de preferencia",
    "set.langshint": "Códigos de idioma separados por comas: es (castellano), es-419 (español latino), en, fr, de, it, ca, pt… Vacío = el idioma de tu navegador.",
    "set.subs": "También me vale la versión original con subtítulos",
    "set.res": "Resolución preferida",
    "set.maxsize": "Tamaño máximo (GB, 0 = sin límite)",
    "set.nocam": "Ocultar copias de cine (CAM) y screeners",
    "media.wholeseason": "Temporada completa",
    "media.seasonn": "Temporada {n}",
    "media.episodes": "{n} episodios",
    "want.list": "Lista de deseos",
    "media.rights": "Solo para contenido que tengas derecho a descargar y compartir: programas de televisión y películas de los que tengas los derechos o permiso, obras de dominio público, Creative Commons y similares. Eres responsable de lo que descargas.",
    "want.rights": "Añade solo títulos que tengas derecho a descargar y compartir (tus propias grabaciones de televisión, obras de dominio público o con licencia libre, contenido para el que tengas permiso).",
    "want.hint": "Películas y episodios que MyMule busca por sí mismo, y descarga cuando aparece un archivo que cumple tus preferencias.",
    "want.empty": "Nada todavía. Abre una película o serie y pulsa \"Añadir a la lista de deseos\".",
    "want.add": "♡ Añadir a la lista de deseos",
    "want.added": "♥ En tu lista de deseos",
    "want.addedmsg": "Añadida a la lista de deseos: MyMule la buscará y la descargará cuando encuentre un buen archivo.",
    "want.notout.digital": "Sale en digital el {d}. Hasta entonces solo habrá copias de cine: añádela a la lista de deseos y MyMule la buscará desde ese día.",
    "want.notout.disc": "Sale en disco el {d}. Hasta entonces solo habrá copias de cine: añádela a la lista de deseos y MyMule la buscará desde ese día.",
    "want.notout.estimated": "Saldrá para casa hacia el {d} (por su estreno en cines). Añádela a la lista de deseos y MyMule la buscará desde entonces.",
    "want.notout.aired": "Se emite el {d}. Añádelo a la lista de deseos y MyMule lo buscará desde entonces.",
    "want.notout.undated": "Aún no se ha emitido y no tiene fecha. Añádelo a la lista de deseos y MyMule lo buscará cuando se emita.",
    "want.waits.digital": "Esperando: sale en digital el {d}",
    "want.waits.disc": "Esperando: sale en disco el {d}",
    "want.waits.estimated": "Esperando: saldrá para casa hacia el {d}",
    "want.waits.aired": "Esperando: se emite el {d}",
    "want.waits.undated": "Esperando: aún sin fecha de emisión",
    "want.pending": "Se buscará en unos minutos",
    "want.searched": "Buscada {n} veces, la última el {d}: aún nada que cumpla tus preferencias",
    "want.downloading": "Encontrada, descargando: {f}",
    "want.done": "Descargada: {f}",
    "want.addedseason": "Añadida a la lista de deseos: MyMule consigue cada episodio de la temporada {n}, el mejor archivo de cada uno, y sigue buscando los que aún no encuentre.",
    "season.status": "{done} de {total} descargados · {dl} descargando · {missing} emitidos aún por encontrar",
    "season.done": "Los {total} episodios descargados",
    "want.searchnow": "Buscar ahora", "want.remove": "Quitar",
    "want.waits.manual": "Esperando: se buscará desde el {d} (fecha elegida)",
    "want.date": "Fecha…", "want.datehint": "Elige el día desde el que buscarla",
    "want.save": "Guardar", "want.cancel": "Cancelar", "want.dateauto": "Cuando salga",
    "want.searching": "Se buscará en un momento.",
    "follow.btn": "★ Seguir la serie desde la temporada {s}",
    "follow.on": "★ Sigues esta serie",
    "follow.added": "Siguiendo: MyMule consigue cada episodio desde la temporada {s}, los ya emitidos y los que vengan.",
    "follow.title": "{t} · siguiendo desde la temporada {s}",
    "follow.status": "{done} descargados · {dl} descargando · {missing} emitidos aún por encontrar · {next}",
    "follow.next": "próximo: T{s}E{e} el {d}",
    "follow.nonext": "ningún episodio nuevo anunciado",
    "follow.listing": "Consultando la lista de episodios…",
    "notes.fake": "⚠ ¿fake? lo dicen {f} de {n}",
    "notes.rating": "★ {r} ({n} votos)", "notes.rating1": "★ {r} (1 voto)",
    "notes.comments": "Lo que dicen los usuarios:",
    "srv.title": "Servidores", "srv.close": "Cerrar",
    "srv.hint": "El servidor al que estás conectado. Las búsquedas globales y la búsqueda de fuentes usan todos igualmente.",
    "srv.auto": "Elección de servidor: automática (el mejor disponible)",
    "srv.prefis": "Usar siempre: {s}",
    "srv.backauto": "Volver a automático", "srv.update": "Actualizar lista",
    "srv.name": "Servidor", "srv.users": "Usuarios", "srv.files": "Ficheros",
    "srv.connected": "conectado", "srv.connect": "Conectar",
    "srv.prefer": "Usar siempre", "srv.unprefer": "No usar siempre",
    "srv.preferhint": "Conectar a este servidor cada vez que arranque MyMule",
    "srv.fails": "{n} intentos fallidos",
    "srv.connecting": "Conectando a {s}…",
    "srv.prefsaved": "Guardado: MyMule usará siempre este servidor (otros solo si no responde).",
    "srv.autosaved": "Guardado: MyMule elegirá el servidor.",
    "srv.updating": "Descargando la lista de servidores…",
    "srv.updated": "{n} servidores ({new} nuevos).",
    "tab.stats": "Estadísticas",
    "stats.speed": "Velocidad", "stats.day": "24 horas", "stats.month": "30 días",
    "stats.daily": "Transferido cada día (últimos 30 días)",
    "stats.down": "Bajada", "stats.up": "Subida",
    "stats.today": "Hoy", "stats.last30": "Últimos 30 días", "stats.alltime": "Desde el {d}",
    "stats.empty": "Las gráficas se llenan cuando MyMule lleva unos minutos en marcha.",
    "tab.settings": "Ajustes",
    "set.library": "Biblioteca de películas y series",
    "set.libhint": "Las películas y episodios que descargues desde la pestaña Películas y series se pueden renombrar, y mover a sus propias carpetas, al terminar.",
    "set.organize": "Organizar películas y series",
    "set.liboff": "Desactivado: las descargas se quedan en la carpeta de descargas con su nombre original.",
    "set.moviesdir": "Carpeta de películas", "set.seriesdir": "Carpeta de series",
    "set.dirhint": "Una carpeta del equipo donde funciona MyMule; se crea si no existe. Déjala vacía para renombrar los ficheros dentro de la carpeta de descargas.",
    "media.saveas": "Al terminar se guardará como {path}",
    "media.renameas": "Al terminar se renombrará a {path} (en la carpeta de descargas)",
    "media.noorganize": "Conservará su nombre: activa «Organizar películas y series» en Ajustes para renombrarlo.",
    "set.movietmpl": "Nombre de las películas", "set.seriestmpl": "Nombre de los episodios",
    "set.example": "Ejemplo:", "set.custom": "Personalizada…",
    "set.tags": "Etiquetas:", "set.tagshint": "\"/\" crea una carpeta; {season:2} añade un cero delante (01).",
    "set.titlelang": "Título en el nombre del fichero", "set.titlelocal": "En tu idioma", "set.titleorig": "Título original",
    "set.share": "Compartir las carpetas de películas y series (con sus subcarpetas)",
    "cat.title": "Categorías",
    "cat.hint": "Carpetas para descargas que no son películas ni episodios (música, libros, programas...). Elige una al añadir una descarga; cuando termine, el archivo se mueve allí.",
    "cat.add": "Añadir una categoría", "cat.name": "Nombre", "cat.dir": "Carpeta, p. ej. /data/musica",
    "cat.share": "Compartir", "cat.remove": "Quitar", "cat.pick": "Categoría",
    "cat.none": "Sin categoría", "cat.btn": "Categoría",
    "cat.hintbtn": "A dónde va el archivo cuando termine. Pulsa para cambiarla.",
    "upd.chip": "Ya está MyMule {v}",
    "upd.hint": "Hay una versión nueva (tienes la {cur}). Pulsa para ver qué trae y cómo actualizar.",
    "upd.install": "Actualizar a {v}",
    "upd.confirm": "¿Instalar esta actualización? MyMule guardará el progreso y se reiniciará.",
    "upd.step.downloading": "Descargando MyMule {v}…",
    "upd.step.installing": "Instalando MyMule {v}…",
    "upd.step.restarting": "Reiniciando MyMule…",
    "upd.step.failed": "Error al actualizar: {error}",
    "set.save": "Guardar", "set.saved": "Guardado.",
    "adv.title": "Ajustes avanzados (mymule.conf)",
    "adv.hint": "Todo lo de mymule.conf: puertos, carpetas, velocidades… Los cambios se escriben en el fichero y se aplican al reiniciar MyMule.",
    "adv.show": "Mostrar ajustes avanzados", "adv.hide": "Ocultar ajustes avanzados",
    "adv.saved": "Guardado en mymule.conf. Reinicia MyMule para aplicar los cambios.",
    "adv.nochange": "No has cambiado nada.",
    "adv.locked": "Se cambia en el propio mymule.conf (decide quién puede entrar en MyMule).",
    "adv.env": "Lo fija la variable de entorno {v}: el valor del fichero no se usa mientras exista.",
    "adv.default": "Por defecto: {v}", "adv.file": "Fichero: {f}",
    "adv.g.net": "Red", "adv.g.dirs": "Carpetas y compartir", "adv.g.speed": "Velocidad y slots",
    "adv.g.other": "Otros", "adv.g.access": "Acceso a MyMule (solo en mymule.conf)",
    "adv.g.notify": "Notificaciones y servidor multimedia",
    "adv.secretset": "Configurado (oculto). Escribe para sustituirlo.",
    "adv.secretnone": "Sin configurar",
    "key.notify_urls": "Enviar notificaciones a",
    "key.schedule_from": "Horario de velocidad: desde (HH:MM)", "key.schedule_to": "Horario de velocidad: hasta (HH:MM)",
    "key.schedule_upload_limit": "Límite de subida en el horario (KB/s)", "key.schedule_download_limit": "Límite de bajada en el horario (KB/s)", "key.notify_on": "Avisar de",
    "key.media_server": "Servidor multimedia", "key.media_server_url": "Dirección del servidor multimedia", "key.media_server_token": "Clave API o token del servidor multimedia",
    "ms.none": "Ninguno",
    "notify.test": "Probar", "notify.testing": "Enviando una prueba…",
    "notify.failed": "falló (el motivo está en el registro de MyMule)",
    "notify.result": "Notificaciones: {n} · Servidor multimedia: {m}. (La prueba usa los ajustes con los que arrancó MyMule.)",
    "adv.router": "Router", "adv.router.off": "MyMule no abre los puertos (upnp = false): ábrelos a mano.",
    "adv.router.open": "Abiertos con {m}: {p}.", "adv.router.fail": "No se pudieron abrir los puertos automáticamente: {e}. Ábrelos a mano para tener HighID.",
    "adv.router.trying": "Probando UPnP / NAT-PMP…",
    "router.ok": "Router · {m}", "router.bad": "Router: puertos a mano", "router.trying": "Router…",
    "key.port": "Puerto TCP", "key.kad": "Red Kad", "key.ed3k": "Red ed3k", "key.ed3k_fetch_nodes": "Obtener nodos ed3k de emule-qt.org cuando se conocen pocos", "key.ed3k_user_hash": "Hash de usuario eD2K que indica que hablas ed3k (pierde los créditos una vez)", "key.kad_port": "Puerto UDP de Kad", "key.kad_nodes_url": "URL del nodes.dat de Kad",
    "key.upnp": "Abrir los puertos en el router (UPnP / NAT-PMP)", "key.ip_filter_url": "URL de la lista de filtro de IPs",
    "key.emule_security_only": "Usar solo servidores de eMule Security",
    "key.server": "Servidor (ip:puerto, vacío = automático)", "key.nick": "Apodo", "key.temp_dir": "Carpeta de descargas a medias",
    "key.download_dir": "Carpeta de descargas terminadas", "key.max_conns": "Conexiones máximas",
    "key.obfuscation": "Ofuscación del protocolo", "key.sharing": "Compartir archivos", "key.share_downloads": "Compartir la carpeta de descargas",
    "key.shared_dirs": "Más carpetas compartidas (separadas por ;)", "key.upload_slots": "Slots de subida",
    "key.upload_limit": "Límite de subida (KB/s, 0 = sin límite)", "key.download_limit": "Límite de descarga (KB/s, 0 = sin límite)",
    "key.api_listen": "Dirección de la API y la web", "key.api_key": "Clave de la API", "key.api_hosts": "Nombres de host extra",
    "key.network_hosts": "Equipos de carpetas de red permitidos", "key.web_ui": "Interfaz web",
    "key.folder_roots": "Dónde puede haber carpetas de descargas",
    "key.tmdb_api_key": "Clave de TMDB", "key.arr_support": "Soporte de Radarr/Sonarr", "key.search_languages": "Idiomas de búsqueda extra",
    "key.arr_hispashare": "Aceptar enlaces magnet de Hispashare (requiere soporte de Radarr/Sonarr)",
    "key.arr_share_days": "Días que se comparten las descargas de Radarr/Sonarr",
    "obf.true": "Cuando el otro lado la admite", "obf.required": "Siempre (menos fuentes)", "obf.false": "Nunca",
    "add.placeholder": "Pega aquí enlaces ed2k:// o ed3k:",
    "add.submit": "Añadir",
    "add.done": "Añadidos: {n}",
    "dl.clear": "Limpiar terminadas",
    "dl.summary": "{n} descargas · {active} activas",
    "dl.empty": "No hay descargas. Busca algo o pega un enlace ed2k://.",
    "dl.pause": "Pausar", "dl.resume": "Reanudar", "dl.cancel": "Cancelar", "dl.remove": "Quitar",
    "dl.rate": "Valorar", "dl.rated": "★ {r}: {l}",
    "rate.title": "Valorar este archivo", "rate.label": "Valoración", "rate.comment": "Comentario (opcional)",
    "rate.hint": "Tu valoración y tu comentario se publican en Kad, como hace eMule, para que los demás distingan los buenos archivos de los fakes.",
    "rate.5": "Excelente", "rate.4": "Bueno", "rate.3": "Regular", "rate.2": "Malo", "rate.1": "Fake o corrupto",
    "rate.save": "Valorar", "rate.cancel": "Cancelar", "rate.remove": "Quitar mi valoración",
    "rate.saved": "Valoración guardada y publicada en Kad.", "rate.savedlater": "Valoración guardada; se publicará en Kad cuando Kad esté conectado.",
    "add.file": "Colección…", "add.filehint": "Añadir todos los archivos de una colección de eMule (.emulecollection) o de un texto con enlaces ed2k",
    "add.collection": "Colección “{c}”",
    "prio.normal": "Prioridad: normal", "prio.high": "Prioridad: alta", "prio.low": "Prioridad: baja",
    "prio.hint": "Las descargas con más prioridad cogen fuentes antes. Pulsa para cambiarla.",
    "dl.preview": "Bajar en orden", "dl.previewon": "Bajar en orden: sí",
    "dl.previewhint": "Descarga primero el principio y el final del archivo y luego el resto en orden, para poder verlo con ▶ Reproducir mientras se descarga.",
    "dl.save": "⬇ Guardar", "dl.savehint": "Bajar el archivo de MyMule a este dispositivo.",
    "dl.watch": "▶ Reproducir", "dl.watchhint": "Reproducir lo que ya está descargado, aquí en el navegador o en VLC.",
    "watch.partial": "Solo se reproduce lo descargado y comprobado: {a} de {b} desde el principio. Si se para, espera a que baje más («Bajar en orden» lo baja en orden).",
    "watch.cantplay": "Tu navegador no puede reproducir este formato (por ejemplo AVI y algunos MKV). Ábrelo en VLC con la dirección de abajo.",
    "watch.vlc": "Para abrirlo en VLC (Medio → Abrir ubicación de red) u otro reproductor:",
    "watch.copy": "Copiar", "watch.copied": "Copiado", "watch.close": "Cerrar",
    "state.downloading": "descargando", "state.queued": "en cola", "state.stalled": "esperando fuentes",
    "state.paused": "en pausa", "state.finished": "terminada",
    "meta.sources": "{n} fuentes", "meta.from": "de {n}", "meta.queue": "en cola en {n}", "meta.rank": "mejor puesto #{n}",
    "meta.eta": "quedan {t}",
    "confirm.cancel": "¿Cancelar esta descarga? Se borra lo descargado.",
    "confirm.remove": "¿Quitar esta descarga terminada de la lista? El fichero se queda en el disco.",
    "confirm.no": "No",
    "search.placeholder": "¿Qué buscas?",
    "search.type": "Tipo", "search.min": "Mín. MB", "search.max": "Máx. MB", "search.ext": "Extensión",
    "search.submit": "Buscar",
    "search.running": "Buscando en todos los servidores… tarda unos 10 segundos.",
    "search.none": "No se ha encontrado nada. Prueba con otras palabras o menos filtros.",
    "type.any": "Cualquiera", "type.video": "Vídeo", "type.audio": "Audio", "type.doc": "Documentos",
    "type.program": "Programas", "type.archive": "Comprimidos", "type.cdimage": "Imágenes de CD/DVD", "type.image": "Imágenes",
    "results.summary": "{n} resultados",
    "results.filter": "Filtrar resultados",
    "results.get": "Descargar seleccionados",
    "results.getn": "Descargar seleccionados ({n})",
    "results.have": "en descargas",
    "results.download": "Descargar",
    "col.name": "Nombre", "col.size": "Tamaño", "col.sources": "Fuentes",
    "share.files": "Ficheros compartidos", "share.upload": "Subida", "share.slots": "Huecos de subida",
    "share.uploading": "Subiendo ahora",
    "share.partial": "{n} a medias", "share.hashing": "calculando hash de {f} ({p}%)", "share.tohash": "{n} pendientes de hash",
    "share.total": "{s} enviados desde que arrancó MyMule", "share.limit": "límite {s}/s", "share.nolimit": "sin límite",
    "share.alltime": "En total", "share.since": "↓ {d} descargados · desde el {t}",
    "share.queue": "{n} esperando en la cola", "share.none": "Ahora mismo nadie te está descargando.",
    "share.off": "Compartir está desactivado (sharing = false en mymule.conf).",
    "share.list": "Lo que compartes ({n})", "share.filter": "Filtrar por nombre o carpeta",
    "share.byname": "Por nombre", "share.byuploaded": "Más subidos", "share.bysize": "Más grandes", "share.bypartial": "A medias primero",
    "share.complete": "Completo", "share.partialparts": "Descargándose · comparte {h} de {p} partes",
    "share.downloading": "descargándose", "share.sent": "↑ {s} subidos desde que arrancó MyMule",
    "share.copylink": "Copiar enlace", "share.copied": "Copiado",
    "share.more": "Se ven {a} de {b}: filtra para encontrar el resto.", "share.nomatch": "Ningún fichero compartido coincide.",
    "share.empty": "Todavía no compartes nada: se comparten las descargas terminadas y las carpetas de shared_dirs.",
    "server.none": "sin conexión", "server.high": "HighID", "server.low": "LowID",
    "kad.connecting": "Kad: conectando", "kad.open": "Kad", "kad.contacts": "contactos",
    "kad.fwhint": "Firewalled: los demás no pueden conectar contigo directamente. Abre en el router el puerto TCP y el UDP de Kad.",
    "kad.buddy": "Firewalled, accesible a través de otro nodo Kad (buddy).",
    "kad.callback": "TCP firewalled, accesible con retrollamadas por UDP.",
    "kad.openhint": "Los demás pueden conectar contigo.",
    "kad.udphint": "Los demás nodos Kad no llegan a tu puerto Kad: ábrelo (UDP) en el router.",
    "kad.error": "Kad: no funciona",
    "ed3k.error": "ed3k: no funciona", "ed3k.searching": "ed3k: buscando nodos", "ed3k.nodes": "nodos",
    "ed3k.openhint": "Los demás pueden conectar contigo.", "ed3k.closedhint": "Los demás no llegan a ti directamente: abre en el router también en UDP el número del puerto TCP.",
    "ed3k.newhint": "ed3k es nueva: entra a través de otros usuarios que la tienen, o con un enlace ed3k:node pegado donde se añaden enlaces.",
    "ed3k.shared": "{n} archivos compartidos en ed3k", "ed3k.tohash": "{n} por leer para ella", "ed3k.moved": "enviado {s}, recibido {r}",
    "server.lowhint": "LowID: los demás no pueden conectar contigo. Abre el puerto en el router.",
    "err.network": "No se puede conectar con MyMule. ¿Está en marcha?",
    "lang.switch": "Ver en español",
    "disk.low": "Disco casi lleno: descargas paradas ({s} libres)",
    "disk.lowhint": "Al disco de las descargas a medias le quedan menos de 512 MB. Siguen solas cuando haya 1 GB libre: borra o mueve algo.",
    "bk.title": "Copia de seguridad",
    "bk.hint": "Ajustes, tu identidad en la red, créditos, estadísticas, lista de deseos, notas, biblioteca y servidores en un fichero (no las descargas a medias). Va cifrado con la contraseña que elijas aquí.",
    "bk.pw": "Contraseña para esta copia",
    "bk.pwhint": "Al menos 8 caracteres. No se guarda en ningún sitio: sin ella la copia no se puede abrir ni restaurar. Sin ella nadie puede leer ni modificar la copia.",
    "bk.make": "Descargar una copia",
    "bk.restore": "Restaurar una copia",
    "bk.file": "Fichero de la copia",
    "bk.rpw": "Su contraseña",
    "bk.restorehint": "MyMule se reinicia para ponerla en su sitio. Quién puede entrar a la web, su clave y las carpetas que puede usar se quedan como están; para restaurarlo todo (llevar MyMule a otro ordenador), ejecuta allí mymule restore.",
    "bk.restorebtn": "Restaurar",
    "bk.short": "La contraseña debe tener al menos 8 caracteres.",
    "bk.made": "Copia descargada. Guarda la contraseña: sin ella no se puede restaurar.",
    "bk.need": "Elige el fichero de la copia y escribe su contraseña.",
    "bk.confirm": "¿Restaurar esta copia? MyMule se reinicia y sus datos se sustituyen por los de la copia.",
    "bk.done": "Restaurada ({n} ficheros, {s} ajustes). MyMule se está reiniciando…",
  },
};
// The language chosen with the EN/ES button, else the browser's first
// one the interface has. (navigator.languages can be empty, with some
// privacy extensions: then navigator.language.)
function savedLang() {
  try { return localStorage.getItem("mymule.lang"); } catch { return null; }
}
const LANG = [savedLang(), ...(navigator.languages || []), navigator.language, "en"]
  .filter(Boolean).map(l => l.slice(0, 2).toLowerCase()).find(l => STRINGS[l]);
document.documentElement.lang = LANG;
// Titles of movies and series are asked for in the browser's language,
// even when the interface itself isn't translated to it.
// The full tag (es-ES, es-MX...) gives each country's titles.
const MEDIA_LANG = ((navigator.languages || [navigator.language || "en"])[0] || "en").slice(0, 10);

function t(key, vars) {
  let s = STRINGS[LANG][key] ?? STRINGS.en[key] ?? key;
  for (const [k, v] of Object.entries(vars || {})) s = s.replaceAll("{" + k + "}", v);
  return s;
}

function translatePage() {
  document.querySelectorAll("[data-t]").forEach(n => { n.textContent = t(n.dataset.t); });
  document.querySelectorAll("[data-tp]").forEach(n => { n.placeholder = t(n.dataset.tp); });
}

// The EN/ES buttons (header and login): they show the other language and
// switch to it, remembered in this browser.
document.querySelectorAll(".lang-toggle").forEach(b => {
  const other = Object.keys(STRINGS).find(l => l !== LANG) || "en";
  b.textContent = other.toUpperCase();
  b.title = STRINGS[other]["lang.switch"] || "";
  b.addEventListener("click", () => {
    try { localStorage.setItem("mymule.lang", other); } catch {}
    location.reload();
  });
});

// ---------- Helpers ----------
const $ = sel => document.querySelector(sel);

// el builds an element; children are nodes or strings (set as text).
function el(tag, attrs, ...children) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") n.className = v;
    else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else if (k === "text") n.textContent = v;
    else if (k === "style") Object.assign(n.style, v);
    else n.setAttribute(k, v === true ? "" : v);
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    n.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return n;
}

const UNITS = ["B", "KB", "MB", "GB", "TB"];
function size(b) {
  b = Number(b) || 0;
  let i = 0;
  while (b >= 1024 && i < UNITS.length - 1) { b /= 1024; i++; }
  return (i === 0 ? Math.round(b) : b.toFixed(b < 10 ? 2 : b < 100 ? 1 : 0)) + " " + UNITS[i];
}
const speed = b => size(b) + "/s";
function duration(s) {
  if (s < 0) return "?";
  const d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60);
  if (d) return d + "d " + h + "h";
  if (h) return h + "h " + m + "m";
  if (m) return m + "m";
  return Math.max(1, Math.floor(s)) + "s";
}

class AuthError extends Error {}

async function api(method, path, body) {
  const opts = { method, headers: { "X-MyMule-UI": "1" }, credentials: "same-origin" };
  if (body instanceof Blob) {
    opts.headers["Content-Type"] = "application/octet-stream";
    opts.body = body;
  } else if (body !== undefined) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  let res;
  try {
    res = await fetch(path, opts);
  } catch {
    throw new Error(t("err.network"));
  }
  if (res.status === 401) { showLogin(); throw new AuthError("unauthorized"); }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || (data.errors || []).join("; ") || res.statusText);
  return data;
}

function showMsg(node, text, kind) {
  node.textContent = text;
  node.className = "msg" + (kind ? " " + kind : "");
  node.hidden = !text;
}

// ---------- Login ----------
function showLogin() {
  stopPolling();
  $("#app").hidden = true;
  $("#login").hidden = false;
  $("#login-key").focus();
}

$("#login-form").addEventListener("submit", async e => {
  e.preventDefault();
  const err = $("#login-error");
  err.hidden = true;
  const res = await fetch("/web/login", {
    method: "POST", credentials: "same-origin",
    headers: { "X-MyMule-UI": "1", "Content-Type": "application/json" },
    body: JSON.stringify({ key: $("#login-key").value }),
  }).catch(() => null);
  if (!res || !res.ok) {
    err.textContent = res ? t("login.wrong") : t("err.network");
    err.hidden = false;
    return;
  }
  $("#login-key").value = "";
  start();
});

async function logout() {
  await fetch("/web/logout", { method: "POST", credentials: "same-origin", headers: { "X-MyMule-UI": "1" } }).catch(() => {});
  status = null;
  showLogin();
}
$("#logout").addEventListener("click", logout);

// ---------- Tabs ----------
// Each tab is an entry in the browser's history (#downloads, #settings...):
// Back goes to the tab before, not out of MyMule, and a tab's address can
// be bookmarked. how: "push" (a click), "replace" (on start) or
// "history" (Back/Forward, already in the address).
const TABS = ["downloads", "media", "search", "sharing", "stats", "settings"];
let currentTab = "downloads";
function selectTab(name, how = "push") {
  if (how !== "history" && location.hash !== "#" + name) {
    if (how === "replace") history.replaceState(null, "", "#" + name);
    else history.pushState(null, "", "#" + name);
  }
  currentTab = name;
  document.querySelectorAll(".tabs button").forEach(b => b.setAttribute("aria-selected", b.dataset.tab === name));
  document.querySelectorAll(".tab").forEach(s => { s.hidden = s.id !== "tab-" + name; });
  if (name === "search") $("#s-q").focus();
  if (name === "media" && $("#work").hidden) $("#m-q").focus();
  if (name === "settings" && !prefsLoaded) loadSettings();
  if (name === "settings") renderAdvRouter();
  clearInterval(statsTimer);
  if (name === "stats") {
    loadStats();
    statsTimer = setInterval(() => { if (currentTab === "stats") loadStats(); }, 60000);
  }
  try { localStorage.setItem("mymule.tab", name); } catch {}
  render();
}
document.querySelectorAll(".tabs button").forEach(b => b.addEventListener("click", () => selectTab(b.dataset.tab)));
window.addEventListener("popstate", () => {
  const name = location.hash.slice(1);
  if (TABS.includes(name) && !$("#app").hidden && name !== currentTab) selectTab(name, "history");
});

// ---------- Status polling ----------
let status = null, timer = null;
let loadedVersion, updateSubmitting = false;

function updateInProgress(state) {
  return ["downloading", "installing", "restarting"].includes(state?.step);
}

async function readStatus() {
  const next = await api("GET", "/api/v1/status");
  if (!next.version) throw new Error(t("err.network"));
  loadedVersion ??= next.version;
  if (next.version !== loadedVersion) {
    stopPolling();
    location.reload();
    return false;
  }
  status = next;
  return true;
}

// One status request at a time: when the daemon is slow to answer (a big
// download being flushed to a slow disk), requests every 2 seconds would
// otherwise pile up and their answers arrive in bursts.
let refreshing = false;
async function refresh() {
  if (refreshing) return;
  refreshing = true;
  try {
    if (await readStatus()) render();
  } catch (e) {
    if (!(e instanceof AuthError) && !updateSubmitting && !updateInProgress(status?.updater)) {
      $("#chip-server").textContent = e.message;
    }
  } finally {
    refreshing = false;
  }
}
function startPolling() {
  stopPolling();
  timer = setInterval(() => { if (!document.hidden) refresh(); }, 2000);
}
function stopPolling() { clearInterval(timer); timer = null; }
document.addEventListener("visibilitychange", () => { if (!document.hidden && timer) refresh(); });

// The lists are drawn again on every refresh; a button pressed just as
// that happened lost its click (pressed on the old one, released on the
// new). While a button is held down they wait.
let holding = false;
document.addEventListener("pointerdown", e => { holding = !!e.target.closest("#dl-list, #slots"); });
// After the click itself, which comes right after the button is let go.
const letGo = () => { if (holding) { holding = false; setTimeout(render, 0); } };
document.addEventListener("pointerup", letGo);
document.addEventListener("pointercancel", letGo);

function render() {
  if (!status) return;
  renderHeader();
  if (holding) return;
  if (currentTab === "downloads") renderDownloads();
  if (currentTab === "sharing") renderSharing();
  if (currentTab === "search") markHave();
  if (currentTab === "media") markHaveReleases();
}

function renderKad(k) {
  const chip = $("#chip-kad");
  if (!k) { chip.hidden = true; return; }
  chip.hidden = false;
  if (k.error) {
    chip.textContent = t("kad.error");
    chip.className = "chip bad";
    chip.title = k.error;
    return;
  }
  if (!k.connected) {
    chip.textContent = t("kad.connecting");
    chip.className = "chip bad";
    chip.title = "";
    return;
  }
  chip.textContent = t("kad.open") + " · " + k.contacts + " " + t("kad.contacts");
  const callbacks = k.udp_tested && !k.udp_firewalled;
  if (!k.firewalled && !k.udp_firewalled) {
    chip.className = "chip ok";
    chip.title = t("kad.openhint");
  } else if (!k.firewalled) {
    chip.className = "chip warn";
    chip.title = t("kad.udphint");
  } else if (k.buddy || callbacks) {
    chip.className = "chip warn";
    chip.title = k.buddy ? t("kad.buddy") : t("kad.callback");
  } else {
    chip.className = "chip warn";
    chip.title = t("kad.fwhint");
  }
}

// renderED3K shows how ed3k is connected.
function renderED3K(k) {
  const chip = $("#chip-ed3k");
  chip.hidden = !k;
  if (!k) return;
  if (k.error) {
    chip.textContent = t("ed3k.error");
    chip.className = "chip bad";
    chip.title = k.error;
    return;
  }
  const about = [t("ed3k.shared", { n: k.shared }) + (k.to_hash ? " (" + t("ed3k.tohash", { n: k.to_hash }) + ")" : ""),
    t("ed3k.moved", { s: size(k.sent), r: size(k.received) })];
  if (!k.contacts) {
    chip.textContent = t("ed3k.searching");
    chip.className = "chip";
    about.unshift(t("ed3k.newhint"));
  } else {
    chip.textContent = "ed3k · " + k.contacts + " " + t("ed3k.nodes");
    chip.className = "chip " + (k.open ? "ok" : "warn");
    about.unshift(t(k.open ? "ed3k.openhint" : "ed3k.closedhint"));
  }
  if (k.link) about.push(k.link);
  chip.title = about.join("\n");
}

// renderRouter shows whether MyMule opened its ports on the router.
function renderRouter(r) {
  renderAdvRouter();
  const chip = $("#chip-router");
  if (!r) { chip.hidden = true; return; }
  chip.hidden = false;
  if (r.method) {
    chip.textContent = t("router.ok", { m: r.method });
    chip.className = "chip ok";
    chip.title = t("adv.router.open", { m: r.method, p: (r.ports || []).join(", ") });
  } else if (r.error) {
    chip.textContent = t("router.bad");
    chip.className = "chip warn";
    chip.title = t("adv.router.fail", { e: r.error });
  } else {
    chip.textContent = t("router.trying");
    chip.className = "chip";
    chip.title = "";
  }
}

function renderHeader() {
  const s = status.server || {};
  const chip = $("#chip-server");
  if (!s.connected) {
    chip.textContent = t("server.none");
    chip.className = "chip chip-button bad";
    chip.title = "";
  } else {
    chip.textContent = (s.name || s.address) + " · " + (s.high_id ? t("server.high") : t("server.low"));
    chip.className = "chip chip-button " + (s.high_id ? "ok" : "warn");
    chip.title = (s.high_id ? s.address : t("server.lowhint")) + " · " + t("srv.title");
  }
  renderKad(status.kad);
  renderED3K(status.ed3k);
  renderRouter(status.router);
  const disk = $("#chip-disk");
  disk.hidden = !status.disk_low;
  if (status.disk_low) {
    disk.textContent = t("disk.low", { s: size(status.disk_low.free) });
    disk.title = t("disk.lowhint");
  }
  $("#chip-down").textContent = "↓ " + speed(status.download_speed);
  $("#chip-up").textContent = "↑ " + speed(status.upload ? status.upload.speed : 0);
  $("#version").textContent = "MyMule " + status.version;
  // A newer version is out: a link to its page (what is new, downloads).
  const up = $("#chip-update"), u = status.update, state = status.updater;
  const install = $("#install-update");
  const page = u && /^https:\/\/github\.com\/i234dev\/MyMule\/releases\//.test(u.url) ? u.url : "";
  up.hidden = !page && !state?.step;
  if (page) up.href = page;
  else up.removeAttribute("href");
  const hint = state && !state.can ? state.why : t("upd.hint", { cur: status.version });
  up.title = state?.error || hint || "";
  up.textContent = state?.step ? t("upd.step." + state.step, { v: state.version, error: state.error || "" })
    : u ? t("upd.chip", { v: u.version }) : "";
  install.hidden = !(u && state?.can);
  install.disabled = updateSubmitting || updateInProgress(state);
  if (u) install.textContent = t("upd.install", { v: u.version });
}

$("#install-update").addEventListener("click", () => {
  const v = status?.update?.version;
  if (!v) return;
  confirmAction(t("upd.confirm"), "MyMule " + v, t("upd.install", { v }), async () => {
    updateSubmitting = true;
    renderHeader();
    try {
      await api("POST", "/api/v1/update", { version: v });
      await refresh();
    } catch (e) {
      if (!(e instanceof AuthError)) alert(e.message);
    } finally {
      updateSubmitting = false;
      render();
    }
  });
});

// ---------- Downloads ----------
function renderDownloads() {
  const list = $("#dl-list");
  const dls = status.downloads || [];
  const active = dls.filter(d => d.state !== "finished" && d.state !== "paused").length;
  $("#dl-summary").textContent = dls.length ? t("dl.summary", { n: dls.length, active }) : "";
  $("#dl-clear").hidden = !dls.some(d => d.state === "finished");
  if (!dls.length) {
    dlRows.clear();
    list.replaceChildren(el("div", { class: "card empty", text: t("dl.empty") }));
    return;
  }
  // Every few seconds only what changed is drawn again: a row's buttons
  // and name when its state, priority, category or rating change; else
  // just its bar and numbers. Rows are moved only when the order changes.
  const cats = categories.map(c => c.name).join("\n");
  const nodes = dls.map(d => {
    const mine = myRatings[d.hash.toUpperCase()];
    const shape = JSON.stringify([d.name, d.state, d.priority, d.preview, d.category, d.media, mine && mine.rating, cats, canWatch(d)]);
    let row = dlRows.get(d.hash);
    if (!row || row.shape !== shape) {
      row = { node: downloadRow(d), shape, numbers: "" };
      dlRows.set(d.hash, row);
    }
    const numbers = JSON.stringify([d.progress, d.done, d.size, d.speed, d.eta, d.sources, d.downloading_from, d.queued_at, d.best_queue_rank, d.ed3k]);
    if (row.numbers !== numbers) {
      row.numbers = numbers;
      row.node.querySelector(".bar span").style.width = Math.min(100, d.progress * 100) + "%";
      row.node.querySelector(".dl-meta").replaceChildren(...downloadMeta(d));
    }
    return row.node;
  });
  const keep = new Set(dls.map(d => d.hash));
  for (const h of dlRows.keys()) if (!keep.has(h)) dlRows.delete(h);
  nodes.forEach((n, i) => { if (list.children[i] !== n) list.insertBefore(n, list.children[i] || null); });
  while (list.children.length > nodes.length) list.lastElementChild.remove();
}

// The rows of the download list, by hash (see renderDownloads).
const dlRows = new Map();

// downloadMeta is the numbers under a download's bar.
function downloadMeta(d) {
  const pct = Math.floor(d.progress * 1000) / 10;
  const meta = [el("span", { text: size(d.done) + " / " + size(d.size) + " (" + pct + "%)" })];
  if (d.state !== "finished") {
    if (d.speed > 0) meta.push(el("span", { text: "↓ " + speed(d.speed) }));
    if (d.eta > 0) meta.push(el("span", { text: t("meta.eta", { t: duration(d.eta) }) }));
    let src = t("meta.sources", { n: d.sources });
    if (d.downloading_from) src += " · " + t("meta.from", { n: d.downloading_from });
    if (d.queued_at) src += " · " + t("meta.queue", { n: d.queued_at });
    if (d.best_queue_rank) src += " · " + t("meta.rank", { n: d.best_queue_rank });
    if (d.ed3k) src += " · ed3k";
    meta.push(el("span", { text: src }));
  }
  return meta;
}

// Files that can be played (in the browser or, with the address, VLC).
const playable = /\.(mp4|m4v|mov|webm|mkv|avi|mpe?g|ts|mp3|m4a|ogg|opus|flac|wav)$/i;
const audioFile = /\.(mp3|m4a|ogg|opus|flac|wav)$/i;

function canWatch(d) {
  return !!d.stream && d.playable > 0 && playable.test(d.name);
}

// watch plays a download, what is downloaded and checked of it, in a
// dialog; and gives its address for VLC.
function watch(d) {
  const dlg = $("#watch");
  const box = $("#watch-player");
  const player = el(audioFile.test(d.name) ? "audio" : "video", { controls: "", preload: "metadata", autoplay: "" });
  const url = new URL(d.stream, location.href).href;
  $("#watch-name").textContent = d.name;
  const partial = $("#watch-partial");
  partial.hidden = d.state === "finished";
  partial.textContent = t("watch.partial", { a: size(d.playable), b: size(d.size) });
  const cant = $("#watch-cant");
  cant.hidden = true;
  player.addEventListener("error", () => { if (player.error && player.error.code >= 3) cant.hidden = false; });
  player.src = d.stream;
  box.replaceChildren(player);
  $("#watch-url").value = url;
  const copy = $("#watch-copy");
  copy.textContent = t("watch.copy");
  copy.onclick = async () => {
    try { await navigator.clipboard.writeText(url); } catch { $("#watch-url").select(); document.execCommand("copy"); }
    copy.textContent = t("watch.copied");
  };
  dlg.onclose = () => { player.pause(); player.removeAttribute("src"); player.load(); box.replaceChildren(); };
  dlg.showModal();
}

function downloadRow(d) {
  const actions = [];
  if (canWatch(d)) actions.push(el("button", { class: "icon", text: t("dl.watch"), title: t("dl.watchhint"), onclick: () => watch(d) }));
  if (d.state !== "finished") {
    // The list is drawn again every few seconds: buttons, not menus.
    const next = { normal: "high", high: "low", low: "normal" }[d.priority || "normal"];
    actions.push(el("button", { class: "icon" + (d.priority && d.priority !== "normal" ? " on" : ""),
      text: t("prio." + (d.priority || "normal")), title: t("prio.hint"),
      onclick: () => setDownload(d, "priority", { priority: next }) }));
    actions.push(el("button", { class: "icon" + (d.preview ? " on" : ""), text: t(d.preview ? "dl.previewon" : "dl.preview"),
      title: t("dl.previewhint"), onclick: () => setDownload(d, "preview", { preview: !d.preview }) }));
    if (!d.media && (categories.length || d.category)) {
      const names = ["", ...categories.map(c => c.name)];
      const next = names[(names.indexOf(d.category || "") + 1) % names.length];
      actions.push(el("button", { class: "icon" + (d.category ? " on" : ""), text: d.category || t("cat.btn"),
        title: t("cat.hintbtn"), onclick: () => setDownload(d, "category", { category: next }) }));
    }
  }
  if (d.state === "paused") actions.push(el("button", { class: "icon", text: t("dl.resume"), onclick: () => act("POST", d, "resume") }));
  else if (d.state !== "finished") actions.push(el("button", { class: "icon", text: t("dl.pause"), onclick: () => act("POST", d, "pause") }));
  const finished = d.state === "finished";
  if (finished && d.stream) {
    // The browser asks where to save it; the page stays.
    actions.push(el("button", { class: "icon", text: t("dl.save"), title: t("dl.savehint"),
      onclick: () => { location.href = d.stream + "&download=1"; } }));
  }
  if (finished) {
    const mine = myRatings[d.hash.toUpperCase()];
    actions.push(el("button", { class: "icon" + (mine ? " on" : ""),
      text: mine ? t("dl.rated", { r: mine.rating, l: t("rate." + mine.rating) }) : t("dl.rate"),
      onclick: () => rateFile(d) }));
  }
  actions.push(el("button", {
    class: "icon", text: finished ? t("dl.remove") : t("dl.cancel"),
    onclick: () => confirmAction(finished ? t("confirm.remove") : t("confirm.cancel"), d.name,
      finished ? t("dl.remove") : t("dl.cancel"), () => act("DELETE", d)),
  }));
  return el("div", { class: "card dl " + d.state },
    el("div", { class: "dl-head" },
      el("span", { class: "dl-name", text: d.name, title: d.name }),
      el("span", { class: "badge " + d.state, text: t("state." + d.state) }),
      el("span", { class: "dl-actions" }, actions)),
    el("div", { class: "bar" }, el("span", { style: { width: Math.min(100, d.progress * 100) + "%" } })),
    el("div", { class: "dl-meta" }, downloadMeta(d)));
}

// The user's ratings of files (published in Kad), by hash.
let myRatings = {};
async function loadRatings() {
  try { myRatings = (await api("GET", "/api/v1/ratings")).ratings || {}; } catch { /* no ratings then */ }
}

// rateFile asks for a rating of a finished download, in a dialog (the list
// is drawn again every few seconds).
function rateFile(d) {
  const dlg = $("#rate");
  const mine = myRatings[d.hash.toUpperCase()];
  $("#rate-name").textContent = d.name;
  $("#rate-val").value = String(mine ? mine.rating : 4);
  $("#rate-comment").value = mine ? mine.comment : "";
  $("#rate-remove").hidden = !mine;
  dlg.returnValue = "";
  dlg.onclose = async () => {
    if (dlg.returnValue !== "ok" && dlg.returnValue !== "remove") return;
    const rating = dlg.returnValue === "remove" ? 0 : Number($("#rate-val").value);
    try {
      const r = await api("PUT", "/api/v1/files/" + d.hash + "/rating",
        { rating, comment: $("#rate-comment").value, name: d.name, size: d.size });
      if (rating) showMsg($("#add-msg"), t(r.published ? "rate.saved" : "rate.savedlater"), "ok");
    } catch (err) {
      if (!(err instanceof AuthError)) showMsg($("#add-msg"), err.message, "bad");
    }
    await loadRatings();
    refresh();
  };
  dlg.showModal();
}

async function setDownload(d, what, body) {
  try {
    await api("POST", "/api/v1/downloads/" + d.hash + "/" + what, body);
  } catch (e) {
    if (!(e instanceof AuthError)) alert(e.message);
  }
  refresh();
}

async function act(method, d, verb) {
  try {
    await api(method, "/api/v1/downloads/" + d.hash + (verb ? "/" + verb : ""));
  } catch (e) {
    if (!(e instanceof AuthError)) alert(e.message);
  }
  refresh();
}

function confirmAction(text, name, okLabel, onOK) {
  const dlg = $("#confirm");
  $("#confirm-text").textContent = text;
  $("#confirm-name").textContent = name;
  $("#confirm-ok").textContent = okLabel;
  dlg.returnValue = "";
  dlg.onclose = () => { if (dlg.returnValue === "ok") onOK(); };
  dlg.showModal();
}

$("#dl-clear").addEventListener("click", async () => {
  try { await api("POST", "/api/v1/downloads/clear"); } catch (e) { if (!(e instanceof AuthError)) alert(e.message); }
  refresh();
});

// A collection file (.emulecollection, or text with links) adds all its
// files.
$("#add-collection").addEventListener("click", () => $("#add-file").click());
$("#add-collection").title = t("add.filehint");
$("#add-file").addEventListener("change", async e => {
  const file = e.target.files[0];
  e.target.value = "";
  if (!file) return;
  const msg = $("#add-msg");
  try {
    const cat = $("#add-cat").value;
    const r = await api("POST", "/api/v1/downloads/collection" + (cat ? "?category=" + encodeURIComponent(cat) : ""), file);
    const what = r.collection ? t("add.collection", { c: r.collection }) + " · " : "";
    showMsg(msg, what + t("add.done", { n: r.added.length }) + (r.errors ? " · " + r.errors.join("; ") : ""), r.errors ? "warn" : "ok");
  } catch (err) {
    if (!(err instanceof AuthError)) showMsg(msg, err.message, "bad");
  }
  refresh();
});

$("#add-form").addEventListener("submit", async e => {
  e.preventDefault();
  const links = $("#add-links").value.match(/ed2k:\/\/\|file\|[^\s]+?\|\/|ed3k:(?:file|node)\?[^\s]+/gi) || [];
  const msg = $("#add-msg");
  if (!links.length) { showMsg(msg, "ed2k://|file|...|/", "bad"); return; }
  try {
    const r = await api("POST", "/api/v1/downloads", { links, category: $("#add-cat").value });
    showMsg(msg, t("add.done", { n: r.added.length }) + (r.errors ? " · " + r.errors.join("; ") : ""), r.errors ? "bad" : "ok");
    $("#add-links").value = "";
  } catch (err) {
    if (!(err instanceof AuthError)) showMsg(msg, err.message, "bad");
  }
  refresh();
});

// ---------- Search ----------
let results = [], selected = new Set(), sortKey = "complete", sortAsc = false, searching = false;

$("#search-form").addEventListener("submit", async e => {
  e.preventDefault();
  if (searching) return;
  const q = $("#s-q").value.trim();
  if (!q) return;
  const params = new URLSearchParams({ q, global: "true" });
  const type = $("#s-type").value;
  if (type) params.set("type", type);
  const mb = v => String(Math.round(Number(v) * 1024 * 1024));
  if ($("#s-min").value) params.set("min", mb($("#s-min").value));
  if ($("#s-max").value) params.set("max", mb($("#s-max").value));
  if ($("#s-ext").value.trim()) params.set("ext", $("#s-ext").value.trim().replace(/^\./, ""));

  const msg = $("#search-msg");
  msg.replaceChildren(el("span", { class: "spinner" }), t("search.running"));
  msg.className = "msg";
  msg.hidden = false;
  searching = true;
  $("#search-form button[type=submit]").disabled = true;
  try {
    const r = await api("GET", "/api/v1/search?" + params);
    results = r.results || [];
    selected.clear();
    $("#results-filter").value = "";
    msg.hidden = results.length > 0;
    if (!results.length) showMsg(msg, t("search.none"));
    renderResults();
  } catch (err) {
    if (!(err instanceof AuthError)) showMsg(msg, err.message, "bad");
  } finally {
    searching = false;
    $("#search-form button[type=submit]").disabled = false;
  }
});

function haveHashes() {
  return new Set((status && status.downloads || []).map(d => d.hash.toUpperCase()));
}

function renderResults() {
  const table = $("#results");
  const filter = $("#results-filter").value.trim().toLowerCase();
  const words = filter.split(/\s+/).filter(Boolean);
  const rows = results
    .filter(r => words.every(w => r.name.toLowerCase().includes(w)))
    .sort((a, b) => {
      const x = sortKey === "name" ? a.name.localeCompare(b.name) : (a[sortKey] - b[sortKey]) || (a.sources - b.sources);
      return sortAsc ? x : -x;
    });
  $("#results-bar").hidden = results.length === 0;
  table.hidden = results.length === 0;
  $("#results-summary").textContent = t("results.summary", { n: rows.length });
  const have = haveHashes();
  table.querySelector("tbody").replaceChildren(...rows.map(r => {
    const h = r.hash.toUpperCase();
    const box = el("input", { type: "checkbox", "aria-label": r.name, checked: selected.has(h) });
    box.addEventListener("change", () => { box.checked ? selected.add(h) : selected.delete(h); updateGetButton(); });
    return el("tr", { class: (r.sources ? "" : "dead") + (have.has(h) ? " have" : ""), "data-hash": h },
      el("td", { class: "check" }, box),
      el("td", { class: "name", text: r.name, "data-have": t("results.have") }),
      el("td", { class: "num", text: size(r.size) }),
      el("td", { class: "num", text: r.complete + (r.sources > r.complete ? " / " + r.sources : "") }),
      el("td", { class: "act" }, el("button", { class: "icon", text: t("results.download"), onclick: () => download([r]) })));
  }));
  table.querySelectorAll("th[data-sort]").forEach(th => {
    th.classList.toggle("sorted", th.dataset.sort === sortKey);
    th.classList.toggle("asc", th.dataset.sort === sortKey && sortAsc);
  });
  $("#results-all").checked = rows.length > 0 && rows.every(r => selected.has(r.hash.toUpperCase()));
  updateGetButton();
}

function markHave() {
  const have = haveHashes();
  document.querySelectorAll("#results tbody tr").forEach(tr => tr.classList.toggle("have", have.has(tr.dataset.hash)));
}

function updateGetButton() {
  const b = $("#results-get");
  b.disabled = selected.size === 0;
  b.textContent = selected.size ? t("results.getn", { n: selected.size }) : t("results.get");
}

document.querySelectorAll("#results th[data-sort]").forEach(th => th.addEventListener("click", () => {
  if (sortKey === th.dataset.sort) sortAsc = !sortAsc;
  else { sortKey = th.dataset.sort; sortAsc = sortKey === "name"; }
  renderResults();
}));
$("#results-filter").addEventListener("input", renderResults);
$("#results-all").addEventListener("change", e => {
  document.querySelectorAll("#results tbody tr").forEach(tr => {
    e.target.checked ? selected.add(tr.dataset.hash) : selected.delete(tr.dataset.hash);
  });
  renderResults();
});
$("#results-get").addEventListener("click", () => download(results.filter(r => selected.has(r.hash.toUpperCase()))));

// download adds files; msg is where to report (the search tab by default).
async function download(list, msg) {
  if (!list.length) return;
  const fromSearch = !msg;
  msg = msg || $("#search-msg");
  try {
    const r = await api("POST", "/api/v1/downloads", { links: list.map(x => x.link),
      category: fromSearch ? $("#results-cat").value : "" });
    showMsg(msg, t("add.done", { n: r.added.length }) + (r.errors ? " · " + r.errors.join("; ") : ""), r.errors ? "bad" : "ok");
    list.forEach(x => selected.delete(x.hash.toUpperCase()));
  } catch (err) {
    if (!(err instanceof AuthError)) showMsg(msg, err.message, "bad");
  }
  await refresh();
  if (fromSearch) renderResults();
}

// ---------- Movies & series ----------
const LANG_NAMES = { es: "ES", "es-419": "LAT", en: "EN", fr: "FR", de: "DE", it: "IT", ca: "CA", pt: "PT" };
let works = [], currentWork = null, releases = [], showHidden = false, findingReleases = false;
// seasonPick: a whole season was searched for ({season, episodes: [{number,
// name}]}); then the best file of each episode is shown, unless allFiles.
let seasonPick = null, allFiles = false;

$("#media-form").addEventListener("submit", async e => {
  e.preventDefault();
  const q = $("#m-q").value.trim();
  if (!q) return;
  const msg = $("#media-msg");
  msg.replaceChildren(el("span", { class: "spinner" }), t("media.searching"));
  msg.className = "msg";
  msg.hidden = false;
  $("#work").hidden = true;
  $("#wanted").hidden = true;
  $("#works").hidden = false;
  currentWork = null;
  try {
    const r = await api("GET", "/api/v1/media/search?" + new URLSearchParams({ q, lang: MEDIA_LANG }));
    works = r.works || [];
    msg.hidden = works.length > 0;
    if (!works.length) showMsg(msg, t("media.none"));
    renderWorks();
  } catch (err) {
    if (!(err instanceof AuthError)) showMsg(msg, err.message, "bad");
  }
});

function workSub(w) {
  const parts = [t(w.kind === "series" ? "media.series" : "media.movie")];
  if (w.year) parts.push(String(w.year));
  if (w.original_title && w.original_title.toLowerCase() !== w.title.toLowerCase()) parts.push(w.original_title);
  return parts.join(" · ");
}

// poster returns the image for a work, or a placeholder.
function poster(w, size) {
  if (!w.poster) return el("div", { class: "poster none", "aria-hidden": "true", text: w.kind === "series" ? "TV" : "🎬" });
  return el("img", { class: "poster", src: "/web/poster/" + size + w.poster, alt: "", loading: size === "w185" ? "lazy" : "eager" });
}

function renderWorks() {
  $("#works").replaceChildren(...works.map(w => el("button", { class: "card work", onclick: () => openWork(w) },
    poster(w, "w185"),
    el("span", { class: "work-text" },
      el("span", { class: "wt", text: w.title + (w.year ? " (" + w.year + ")" : "") }),
      el("span", { class: "wo", text: workSub(w) }),
      w.description ? el("span", { class: "wd", text: w.description }) : null))));
}

$("#work-back").addEventListener("click", () => {
  $("#work").hidden = true;
  $("#works").hidden = false;
  currentWork = null;
});

function openWork(w) {
  currentWork = w;
  releases = [];
  showHidden = false;
  $("#works").hidden = true;
  $("#media-msg").hidden = true;
  $("#work").hidden = false;
  $("#w-title").textContent = w.title + (w.year ? " (" + w.year + ")" : "");
  $("#w-sub").textContent = workSub(w);
  $("#w-desc").textContent = w.description || "";
  $("#w-poster").replaceChildren(poster(w, "w342"));
  $("#releases").replaceChildren();
  $("#rel-bar").hidden = true;
  $("#wanted").hidden = true;
  $("#w-avail").hidden = true;
  $("#w-want").hidden = true;
  $("#w-follow").hidden = true;
  const series = w.kind === "series";
  $("#episode-form").hidden = !series;
  if (series) {
    $("#w-season").value = "";
    $("#w-episode").value = "";
    showMsg($("#rel-msg"), t("media.pickseason"));
    setPickers(false);
    loadSeasons(w);
  } else {
    findReleases();
  }
}

// setPickers shows season/episode lists (known seasons) or number boxes.
function setPickers(lists) {
  document.querySelectorAll("#episode-form .pick-list").forEach(n => { n.hidden = !lists; });
  document.querySelectorAll("#episode-form .pick-num").forEach(n => { n.hidden = lists; });
}

async function loadSeasons(w) {
  let seasons = [];
  try {
    const r = await api("GET", "/api/v1/media/" + encodeURIComponent(w.id) + "?" + new URLSearchParams({ lang: MEDIA_LANG }));
    seasons = (r.work && r.work.seasons) || [];
  } catch { /* numbers then */ }
  if (currentWork !== w) return;
  showFollowButton(w, 1);
  if (!seasons.length) { setPickers(false); $("#w-season").focus(); return; }
  $("#w-season-sel").replaceChildren(...seasons.map(s => el("option", { value: s.number,
    text: (s.name || t("media.seasonn", { n: s.number })) + (s.episodes ? " · " + t("media.episodes", { n: s.episodes }) : "") })));
  setPickers(true);
  loadEpisodes(w);
}

async function loadEpisodes(w) {
  const season = $("#w-season-sel").value;
  const sel = $("#w-episode-sel");
  sel.replaceChildren(el("option", { value: "", text: t("media.wholeseason") }));
  try {
    const r = await api("GET", "/api/v1/media/" + encodeURIComponent(w.id) + "/season/" + season + "?" + new URLSearchParams({ lang: MEDIA_LANG }));
    if (currentWork !== w || $("#w-season-sel").value !== season) return;
    sel.append(...(r.episodes || []).map(e => el("option", { value: e.number,
      text: e.number + (e.name ? " · " + e.name : "") })));
  } catch { /* the whole season can still be searched */ }
}

$("#w-season-sel").addEventListener("change", () => {
  if (!currentWork) return;
  loadEpisodes(currentWork);
  showFollowButton(currentWork, Number($("#w-season-sel").value) || 1);
});

// pickedEpisode is the season and episode chosen (0 = any).
function pickedEpisode() {
  const lists = !$("#episode-form .pick-list").hidden;
  const season = Number(lists ? $("#w-season-sel").value : $("#w-season").value) || 0;
  const episode = Number(lists ? $("#w-episode-sel").value : $("#w-episode").value) || 0;
  return { season, episode };
}

$("#episode-form").addEventListener("submit", e => { e.preventDefault(); findReleases(); });

async function findReleases() {
  if (!currentWork || findingReleases) return;
  const w = currentWork;
  const params = new URLSearchParams({ lang: MEDIA_LANG });
  seasonPick = null;
  allFiles = false;
  if (w.kind === "series") {
    const p = pickedEpisode();
    if (p.season) params.set("season", p.season);
    if (p.episode) params.set("episode", p.episode);
    if (p.season && !p.episode) {
      const eps = [...document.querySelectorAll("#w-episode-sel option")].filter(o => o.value)
        .map(o => ({ number: Number(o.value), name: o.textContent.replace(/^\d+( · )?/, "") }));
      seasonPick = { season: p.season, episodes: eps };
    }
  }
  const titles = [w.title, w.original_title].filter((x, i, a) =>
    x && a.findIndex(y => y && y.toLowerCase() === x.toLowerCase()) === i);
  const msg = $("#rel-msg");
  msg.replaceChildren(el("span", { class: "spinner" }), t("media.finding", { q: titles.join(" / ") }));
  msg.className = "msg";
  msg.hidden = false;
  $("#releases").replaceChildren();
  $("#rel-bar").hidden = true;
  findingReleases = true;
  try {
    const r = await api("GET", "/api/v1/media/" + encodeURIComponent(w.id) + "/releases?" + params);
    if (currentWork !== w) return; // the user went elsewhere meanwhile
    releases = r.releases || [];
    msg.hidden = releases.length > 0;
    if (!releases.length) showMsg(msg, t("media.nofiles"));
    renderReleases();
    showWantButton(w, r.available);
    loadReleaseNotes(w);
  } catch (err) {
    if (!(err instanceof AuthError)) showMsg(msg, err.message, "bad");
  } finally {
    findingReleases = false;
  }
}

$("#rel-hidden").addEventListener("click", () => { showHidden = !showHidden; renderReleases(); });

function releaseTags(r) {
  const tags = [];
  if (r.recommended) tags.push(el("span", { class: "tag best", text: "★ " + t("media.best") }));
  const langs = r.info.languages || [];
  for (const l of langs) tags.push(el("span", { class: "tag lang", text: LANG_NAMES[l] || l.toUpperCase() }));
  if (!langs.length && r.guessed_language) {
    const l = LANG_NAMES[r.guessed_language] || r.guessed_language.toUpperCase();
    tags.push(el("span", { class: "tag lang", text: t("media.guess", { l }) }));
  }
  if (r.info.subs) tags.push(el("span", { class: "tag", text: t("media.subs") }));
  if (r.info.resolution) tags.push(el("span", { class: "tag", text: r.info.resolution }));
  if (r.info.source) {
    const bad = r.info.source === "cam" || r.info.source === "screener";
    tags.push(el("span", { class: "tag" + (bad ? " warn" : ""), text: r.info.source }));
  }
  if (r.info.season) {
    const se = "S" + String(r.info.season).padStart(2, "0") + (r.info.episode ? "E" + String(r.info.episode).padStart(2, "0") : "");
    tags.push(el("span", { class: "tag", text: se }));
  }
  tags.push(el("span", { text: size(r.size) }));
  tags.push(el("span", { text: t("meta.sources", { n: r.complete + (r.sources > r.complete ? "/" + r.sources : "") }) }));
  if (r.hidden) tags.push(el("span", { class: "tag warn", text: t("media.why." + r.hidden_why) }));
  const n = notesByHash.get(r.hash.toUpperCase());
  if (n && n.votes) {
    const tip = n.comments.length
      ? [t("notes.comments"), ...n.comments.map(c => (c.rating ? "★" + c.rating + " " : "") + c.comment)].join("\n")
      : null;
    tags.push(n.suspect
      ? el("span", { class: "tag bad", text: t("notes.fake", { f: n.fake, n: n.votes }), title: tip })
      : el("span", { class: "tag", text: t(n.votes === 1 ? "notes.rating1" : "notes.rating", { r: n.average.toLocaleString(LANG, { maximumFractionDigits: 1 }), n: n.votes }), title: tip }));
  }
  return tags;
}

// What users say about the first files found (their ratings and comments,
// from Kad), asked once the list is shown.
const notesByHash = new Map();
const NOTES_FOR = 6;
async function loadReleaseNotes(w) {
  // A whole season: the best file of each episode (at most 30).
  const first = seasonPick ? seasonBest().filter(e => e.best).map(e => e.best).slice(0, 30)
    : releases.filter(r => !r.hidden).slice(0, NOTES_FOR);
  await Promise.all(first.map(async r => {
    const h = r.hash.toUpperCase();
    if (notesByHash.has(h)) return;
    try {
      const res = await api("GET", "/api/v1/files/" + h + "/notes?" + new URLSearchParams({ size: r.size }));
      notesByHash.set(h, res.notes);
      if (currentWork === w && res.notes.votes) renderReleases();
    } catch { /* no notes then */ }
  }));
}

// suspect: users call this file fake (see loadReleaseNotes).
const suspect = r => !!(notesByHash.get(r.hash.toUpperCase()) || {}).suspect;

// seasonBest is, for each episode of the season searched for, its best
// file: not hidden, not called fake (null when there is none).
function seasonBest() {
  const s = seasonPick.season;
  const inSeason = r => !r.info.season || r.info.season === s;
  let eps = seasonPick.episodes.map(e => e.number);
  if (!eps.length) { // no episode list: the episodes the files name
    eps = [...new Set(releases.filter(r => r.info.episode && inSeason(r)).map(r => r.info.episode))].sort((a, b) => a - b);
  }
  return eps.map(n => ({
    number: n,
    name: (seasonPick.episodes.find(e => e.number === n) || {}).name || "",
    best: releases.find(r => !r.hidden && !suspect(r) && r.info.episode === n && inSeason(r)) || null,
  }));
}

function releaseCard(r, have, episode) {
  const inDl = have.has(r.hash.toUpperCase());
  return el("div", { class: "card rel" + (r.recommended ? " recommended" : "") + (r.hidden ? " hidden" : ""), "data-hash": r.hash.toUpperCase() },
    el("div", { class: "rel-head" },
      el("span", { class: "rel-name", text: r.name, title: r.name }),
      el("button", {
        class: inDl ? "icon" : "primary small", disabled: inDl,
        text: inDl ? t("results.have") : t("results.download"),
        onclick: () => downloadRelease(r, episode),
      })),
    el("div", { class: "tags" }, releaseTags(r)));
}

// renderSeason shows the best file of each episode of a season.
function renderSeason() {
  const have = haveHashes();
  const eps = seasonBest();
  for (const r of releases) r.recommended = eps.some(e => e.best === r);
  const found = eps.filter(e => e.best);
  $("#rel-bar").hidden = false;
  $("#rel-summary").textContent = t("media.seasonsummary", { have: found.length, n: eps.length });
  const todo = found.filter(e => !have.has(e.best.hash.toUpperCase()));
  const dl = $("#rel-dlall");
  dl.hidden = todo.length === 0;
  dl.textContent = t("media.dlall", { n: todo.length });
  dl.onclick = () => downloadSeason(todo);
  $("#rel-hidden").hidden = true;
  $("#releases").replaceChildren(...eps.map(e => el("div", { class: "ep-group" },
    el("div", { class: "ep-title", text: t("media.ep", { n: e.number }) + (e.name ? " · " + e.name : "") }),
    e.best ? releaseCard(e.best, have, e.number) : el("p", { class: "muted ep-none", text: t("media.epnone") }))));
}

// downloadSeason adds the best file of each episode, one after the other.
async function downloadSeason(list) {
  const w = currentWork, msg = $("#rel-msg");
  $("#rel-dlall").disabled = true;
  let n = 0;
  for (const e of list) {
    try {
      await api("POST", "/api/v1/media/download", { link: e.best.link, work_id: w.id, lang: MEDIA_LANG, season: seasonPick.season, episode: e.number });
      n++;
    } catch (err) {
      if (err instanceof AuthError) return;
      showMsg(msg, t("media.ep", { n: e.number }) + ": " + err.message, "bad");
    }
  }
  $("#rel-dlall").disabled = false;
  if (n) showMsg(msg, t("media.dlalldone", { n }), "ok");
  await refresh();
  renderReleases();
}

$("#rel-all").addEventListener("click", () => { allFiles = !allFiles; renderReleases(); });

function renderReleases() {
  const ra = $("#rel-all");
  ra.hidden = !seasonPick;
  ra.textContent = t(allFiles ? "media.byepisode" : "media.allfiles");
  if (seasonPick && !allFiles) { renderSeason(); return; }
  $("#rel-dlall").hidden = true;
  const hidden = releases.filter(r => r.hidden).length;
  // Files called fake go after the others, and the recommendation goes to
  // the best one that is not.
  const shown = releases.filter(r => (showHidden || !r.hidden) && !suspect(r))
    .concat(releases.filter(r => (showHidden || !r.hidden) && suspect(r)));
  const best = shown.find(r => !r.hidden && !suspect(r));
  for (const r of releases) r.recommended = r === best;
  $("#rel-bar").hidden = releases.length === 0;
  $("#rel-summary").textContent = t("media.summary", { n: releases.length - hidden });
  const hb = $("#rel-hidden");
  hb.hidden = hidden === 0;
  hb.textContent = t(showHidden ? "media.hidehidden" : "media.showhidden", { n: hidden });
  const have = haveHashes();
  $("#releases").replaceChildren(...shown.map(r => releaseCard(r, have)));
}

// downloadRelease adds a file of the open movie or series, telling MyMule
// what it is so it can be renamed into the library when it finishes.
async function downloadRelease(r, episode) {
  const w = currentWork, msg = $("#rel-msg");
  const body = { link: r.link, work_id: w.id, lang: MEDIA_LANG };
  if (w.kind === "series") {
    const p = pickedEpisode();
    body.season = p.season;
    body.episode = episode || p.episode || r.info.episode || 0;
  }
  try {
    const res = await api("POST", "/api/v1/media/download", body);
    // Say right away what will happen to the file when it finishes.
    let what;
    if (!res.organize) what = t("media.noorganize");
    else if (res.folder) what = t("media.saveas", { path: res.folder.replace(/[\\/]+$/, "") + "/" + res.file });
    else what = t("media.renameas", { path: res.file });
    showMsg(msg, t("add.done", { n: res.added.length }) + " · " + what, res.organize ? "ok" : "warn");
  } catch (err) {
    if (!(err instanceof AuthError)) showMsg(msg, err.message, "bad");
  }
  await refresh();
  renderReleases();
}

function markHaveReleases() {
  if (!releases.length) return;
  const have = haveHashes();
  document.querySelectorAll("#releases .rel").forEach(n => {
    const b = n.querySelector("button");
    if (b && have.has(n.dataset.hash) && !b.disabled) {
      b.disabled = true;
      b.className = "icon";
      b.textContent = t("results.have");
    }
  });
}

// ---------- Wish list ----------
let wantedList = [], wantedTimer = null, editingWanted = null;

// wantedID is the wish list identifier of a work, season and episode.
function wantedID(workID, season, episode) {
  return season || episode ? workID + ":s" + (season || 0) + "e" + (episode || 0) : workID;
}

function isUndated(d) { return !d || new Date(d).getFullYear() >= 9999; }
function day(d) { return new Date(d).toLocaleDateString(LANG, { day: "numeric", month: "long", year: "numeric" }); }

// showWantButton offers the wish list for the open work (and, when it is
// not out at home yet, says when it will be).
function showWantButton(w, available) {
  const avail = $("#w-avail");
  if (available) {
    avail.textContent = isUndated(available.date) ? t("want.notout.undated")
      : t("want.notout." + available.kind, { d: day(available.date) });
    avail.hidden = false;
  } else {
    avail.hidden = true;
  }
  const p = w.kind === "series" ? pickedEpisode() : { season: 0, episode: 0 };
  showFollowButton(w, p.season || 1);
  const id = wantedID(w.id, p.season, p.episode);
  const b = $("#w-want");
  const have = wantedList.some(e => e.id === id);
  b.textContent = t(have ? "want.added" : "want.add");
  b.disabled = have;
  b.hidden = false;
  b.onclick = async () => {
    try {
      await api("POST", "/api/v1/wanted", { work_id: w.id, lang: MEDIA_LANG, season: p.season, episode: p.episode });
      b.textContent = t("want.added");
      b.disabled = true;
      showMsg($("#rel-msg"), p.season && !p.episode ? t("want.addedseason", { n: p.season }) : t("want.addedmsg"), "ok");
      loadWanted();
    } catch (err) {
      if (!(err instanceof AuthError)) showMsg($("#rel-msg"), err.message, "bad");
    }
  };
}

// showFollowButton offers to follow a series from the season chosen.
function showFollowButton(w, season) {
  const b = $("#w-follow");
  if (w.kind !== "series") { b.hidden = true; return; }
  const on = wantedList.some(e => e.id === w.id + ":follow");
  b.textContent = on ? t("follow.on") : t("follow.btn", { s: season });
  b.disabled = on;
  b.hidden = false;
  b.onclick = async () => {
    try {
      await api("POST", "/api/v1/wanted", { work_id: w.id, lang: MEDIA_LANG, follow: true, from_season: season });
      b.textContent = t("follow.on");
      b.disabled = true;
      showMsg($("#rel-msg"), t("follow.added", { s: season }), "ok");
      loadWanted();
    } catch (err) {
      if (!(err instanceof AuthError)) showMsg($("#rel-msg"), err.message, "bad");
    }
  };
}

async function loadWanted() {
  try {
    const r = await api("GET", "/api/v1/wanted");
    wantedList = r.wanted || [];
  } catch { return; }
  $("#wanted-count").textContent = wantedList.length ? "(" + wantedList.length + ")" : "";
  // Not while a date is being edited: drawing the list again would lose it.
  if (!$("#wanted").hidden && !editingWanted) renderWanted();
}

function followStatus(e) {
  const now = new Date();
  const eps = e.episodes || [];
  if (!eps.length) return t("follow.listing");
  const aired = x => x.airs && new Date(x.airs) <= now;
  const done = eps.filter(x => x.status === "done").length;
  const dl = eps.filter(x => x.status === "downloading").length;
  const missing = eps.filter(x => x.status === "wanted" && aired(x)).length;
  const next = eps.find(x => x.status === "wanted" && !aired(x));
  const nx = next && next.airs ? t("follow.next", { s: next.season, e: next.episode, d: day(next.airs) }) : t("follow.nonext");
  if (e.to_season) { // a whole season: done when every episode is
    if (e.status === "done") return t("season.done", { total: eps.length });
    return t("season.status", { done, total: eps.length, dl, missing }) + (next ? " · " + nx : "");
  }
  return t("follow.status", { done, dl, missing, next: nx });
}

function wantedStatus(e) {
  if (e.follow) return followStatus(e);
  if (e.status === "downloading") return t("want.downloading", { f: e.file });
  if (e.status === "done") return t("want.done", { f: e.file });
  if (e.not_before && new Date(e.not_before) > new Date() && !e.force) {
    return isUndated(e.not_before) ? t("want.waits.undated") : t("want.waits." + e.not_before_is, { d: day(e.not_before) });
  }
  if (e.searches && e.last_search) return t("want.searched", { n: e.searches, d: new Date(e.last_search).toLocaleString(LANG) });
  return t("want.pending");
}

function renderWanted() {
  const list = $("#wanted-list");
  if (!wantedList.length) {
    list.replaceChildren(el("p", { class: "muted", text: t("want.empty") }));
    return;
  }
  list.replaceChildren(...wantedList.map(e => {
    let title = e.title + (e.year ? " (" + e.year + ")" : "");
    if (e.to_season) title += " · " + t("media.seasonn", { n: e.to_season });
    else if (e.follow) title = t("follow.title", { t: title, s: e.from_season });
    else if (e.season) title += " · " + t("media.seasonn", { n: e.season }) + (e.episode ? " · " + t("media.episode") + " " + e.episode : "");
    const text = el("div", { class: "wanted-text" },
      el("strong", { text: title }),
      el("span", { class: "muted", text: wantedStatus(e) }));
    return el("div", { class: "card wanted-row" },
      poster({ poster: e.poster, kind: e.kind }, "w185"),
      text,
      el("div", { class: "wanted-actions" },
        e.status === "wanted" ? el("button", { class: "ghost small", text: t("want.date"), title: t("want.datehint"), onclick: () => editWantedDate(e, text) }) : null,
        e.status === "wanted" || (e.follow && e.status !== "done") ? el("button", { class: "ghost small", text: t("want.searchnow"), onclick: () => wantedAction("POST", e.id, "/search") }) : null,
        el("button", { class: "ghost small", text: t("want.remove"), onclick: () => wantedAction("DELETE", e.id, "") })));
  }));
}

// editWantedDate shows a date box in place of an entry's status.
function editWantedDate(e, text) {
  editingWanted = e.id;
  const box = el("input", { type: "date", min: new Date().toISOString().slice(0, 10) });
  if (e.not_before_is === "manual") box.value = e.not_before.slice(0, 10);
  const done = () => { editingWanted = null; renderWanted(); };
  const save = async date => {
    try {
      await api("POST", "/api/v1/wanted/" + encodeURIComponent(e.id) + "/date", { date });
    } catch (err) {
      if (!(err instanceof AuthError)) showMsg($("#wanted-msg"), err.message, "bad");
    }
    editingWanted = null;
    loadWanted();
  };
  text.replaceChildren(el("strong", { text: e.title }),
    el("span", { class: "wanted-date" }, box,
      el("button", { class: "primary small", text: t("want.save"), onclick: () => box.value && save(box.value) }),
      el("button", { class: "ghost small", text: t("want.dateauto"), onclick: () => save("") }),
      el("button", { class: "ghost small", text: t("want.cancel"), onclick: done })));
  box.focus();
}

async function wantedAction(method, id, suffix) {
  try {
    await api(method, "/api/v1/wanted/" + encodeURIComponent(id) + suffix);
    if (suffix === "/search") showMsg($("#wanted-msg"), t("want.searching"), "ok");
  } catch (err) {
    if (!(err instanceof AuthError)) showMsg($("#wanted-msg"), err.message, "bad");
  }
  loadWanted();
}

$("#wanted-open").addEventListener("click", () => {
  $("#works").hidden = true;
  $("#work").hidden = true;
  $("#media-msg").hidden = true;
  $("#wanted-msg").hidden = true;
  $("#wanted").hidden = false;
  currentWork = null;
  renderWanted();
  loadWanted();
  clearInterval(wantedTimer);
  wantedTimer = setInterval(() => {
    if ($("#wanted").hidden || currentTab !== "media") clearInterval(wantedTimer);
    else loadWanted();
  }, 30000);
});

// ---------- Statistics ----------
let statsRange = "day", statsData = null, statsTimer = null;

async function loadStats() {
  try {
    statsData = await api("GET", "/api/v1/stats/history");
  } catch (err) {
    if (!(err instanceof AuthError)) showMsg($("#stats-msg"), err.message, "bad");
    return;
  }
  renderStats();
}

document.querySelectorAll("#tab-stats [data-range]").forEach(b => b.addEventListener("click", () => {
  statsRange = b.dataset.range;
  renderStats();
}));
window.addEventListener("resize", () => { if (currentTab === "stats" && statsData) renderStats(); });

const SVGNS = "http://www.w3.org/2000/svg";
function svg(tag, attrs, ...kids) {
  const n = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs || {})) n.setAttribute(k, v);
  for (const k of kids) n.append(k);
  return n;
}

// niceMax rounds a maximum up to a round number in the unit it is shown
// in (KB, MB, GB: powers of 1024), so the axis reads 1, 2, 4, 5, 8 MB...
function niceMax(v) {
  if (v <= 0) return 1024;
  const unit = Math.pow(1024, Math.max(0, Math.floor(Math.log(v) / Math.log(1024))));
  const x = v / unit;
  const p = Math.pow(10, Math.floor(Math.log10(x)));
  for (const m of [1, 2, 4, 5, 8, 10]) if (x <= m * p) return m * p * unit;
  return 10 * p * unit;
}

function legend(node, items) {
  node.replaceChildren(...items.map(it => el("span", { class: "legend-item" },
    el("span", { class: "swatch " + it.cls }), el("span", { text: it.label }), it.value ? el("span", { class: "muted", text: it.value }) : null)));
}

function renderStats() {
  document.querySelectorAll("#tab-stats [data-range]").forEach(b => b.classList.toggle("on", b.dataset.range === statsRange));
  const d = statsData || {};
  const pts = (statsRange === "day" ? d.minutes : d.hours) || [];
  const days = (d.days || []).slice(-30);
  const msg = $("#stats-msg");
  msg.hidden = true;
  if (!pts.length && !days.length) showMsg(msg, t("stats.empty"));
  renderTiles(days);
  renderSpeedChart(pts, statsRange === "day" ? 60e3 : 3600e3);
  renderDailyChart(days);
}

function renderTiles(days) {
  const today = days.length ? days[days.length - 1] : null;
  const sum = k => days.reduce((a, x) => a + x[k], 0);
  const tiles = [
    [t("stats.today"), today ? today.down : 0, today ? today.up : 0],
    [t("stats.last30"), sum("down"), sum("up")],
  ];
  if (status && status.totals) {
    tiles.push([t("stats.alltime", { d: new Date(status.totals.since).toLocaleDateString(LANG) }), status.totals.downloaded, status.totals.uploaded]);
  }
  $("#stat-tiles").replaceChildren(...tiles.map(([title, down, up]) => el("div", { class: "card stat-tile" },
    el("div", { class: "muted", text: title }),
    el("div", { class: "stat-big" }, el("span", { class: "stat-down", text: "↓ " + size(down) }), " ", el("span", { class: "stat-up", text: "↑ " + size(up) })))));
}

// renderSpeedChart draws the download and upload speed over time; step is
// the time between points (a gap means MyMule was not running).
function renderSpeedChart(pts, step) {
  const box = $("#speed-chart");
  const W = Math.max(320, box.clientWidth || 800), H = 220, L = 64, R = 12, T = 10, B = 26;
  const last = pts.length ? pts[pts.length - 1] : null;
  legend($("#speed-legend"), [
    { cls: "s-down", label: t("stats.down"), value: last ? speed(last.down) : "" },
    { cls: "s-up", label: t("stats.up"), value: last ? speed(last.up) : "" },
  ]);
  if (!pts.length) { box.replaceChildren(); return; }
  const t0 = new Date(pts[0].t).getTime(), t1 = Math.max(new Date(last.t).getTime(), t0 + step);
  const yMax = niceMax(Math.max(...pts.map(p => Math.max(p.down, p.up))));
  const x = ms => L + (ms - t0) / (t1 - t0) * (W - L - R);
  const y = v => T + (1 - v / yMax) * (H - T - B);
  const g = svg("svg", { viewBox: `0 0 ${W} ${H}`, width: W, height: H, class: "chart-svg", role: "img" });
  for (let i = 0; i <= 4; i++) {
    const v = yMax * i / 4;
    g.append(svg("line", { x1: L, x2: W - R, y1: y(v), y2: y(v), class: "grid" }));
    g.append(svg("text", { x: L - 6, y: y(v) + 4, class: "axis", "text-anchor": "end" }, speed(v)));
  }
  // Time labels: every 3 hours, or every 5 days.
  const tick = statsRange === "day" ? 3 * 3600e3 : 5 * 86400e3;
  for (let ms = Math.ceil(t0 / tick) * tick; ms <= t1; ms += tick) {
    const dt = new Date(ms);
    const label = statsRange === "day" ? dt.toLocaleTimeString(LANG, { hour: "2-digit", minute: "2-digit" }) : dt.toLocaleDateString(LANG, { day: "numeric", month: "short" });
    g.append(svg("text", { x: x(ms), y: H - 8, class: "axis", "text-anchor": "middle" }, label));
  }
  for (const [k, cls] of [["down", "s-down"], ["up", "s-up"]]) {
    let d = "", prev = null;
    for (const p of pts) {
      const ms = new Date(p.t).getTime();
      d += (prev === null || ms - prev > 2.5 * step ? "M" : "L") + x(ms).toFixed(1) + "," + y(p[k]).toFixed(1);
      prev = ms;
    }
    g.append(svg("path", { d, class: "series " + cls }));
  }
  // Hover: a line and the values at the nearest point.
  const cross = svg("line", { y1: T, y2: H - B, class: "cross", visibility: "hidden" });
  const tip = el("div", { class: "chart-tip", hidden: true });
  const hit = svg("rect", { x: L, y: T, width: W - L - R, height: H - T - B, fill: "transparent" });
  const move = ev => {
    const r = g.getBoundingClientRect();
    const ms = t0 + ((ev.clientX - r.left) * (W / r.width) - L) / (W - L - R) * (t1 - t0);
    let best = pts[0];
    for (const p of pts) if (Math.abs(new Date(p.t) - ms) < Math.abs(new Date(best.t) - ms)) best = p;
    const px = x(new Date(best.t).getTime());
    cross.setAttribute("x1", px); cross.setAttribute("x2", px); cross.setAttribute("visibility", "visible");
    const when = new Date(best.t).toLocaleString(LANG, statsRange === "day" ? { hour: "2-digit", minute: "2-digit" } : { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
    tip.replaceChildren(el("div", { class: "muted", text: when }),
      el("div", { class: "stat-down", text: "↓ " + speed(best.down) }), el("div", { class: "stat-up", text: "↑ " + speed(best.up) }));
    tip.hidden = false;
    const left = px / W * r.width;
    tip.style.left = Math.min(left + 12, r.width - 150) + "px";
  };
  hit.addEventListener("pointermove", move);
  hit.addEventListener("pointerleave", () => { tip.hidden = true; cross.setAttribute("visibility", "hidden"); });
  g.append(cross, hit);
  box.replaceChildren(g, tip);
}

// renderDailyChart draws what was transferred each day, two bars a day.
function renderDailyChart(days) {
  const box = $("#daily-chart");
  legend($("#daily-legend"), [{ cls: "s-down", label: t("stats.down") }, { cls: "s-up", label: t("stats.up") }]);
  if (!days.length) { box.replaceChildren(); return; }
  const W = Math.max(320, box.clientWidth || 800), H = 200, L = 64, R = 12, T = 10, B = 26;
  const yMax = niceMax(Math.max(...days.map(d => Math.max(d.down, d.up))));
  const y = v => T + (1 - v / yMax) * (H - T - B);
  const slot = (W - L - R) / Math.max(days.length, 7);
  const bw = Math.max(2, Math.min(14, (slot - 6) / 2));
  const g = svg("svg", { viewBox: `0 0 ${W} ${H}`, width: W, height: H, class: "chart-svg", role: "img" });
  for (let i = 0; i <= 4; i++) {
    const v = yMax * i / 4;
    g.append(svg("line", { x1: L, x2: W - R, y1: y(v), y2: y(v), class: "grid" }));
    g.append(svg("text", { x: L - 6, y: y(v) + 4, class: "axis", "text-anchor": "end" }, size(v)));
  }
  const tip = el("div", { class: "chart-tip", hidden: true });
  days.forEach((d, i) => {
    const cx = L + slot * i + slot / 2;
    const bar = (v, off, cls) => {
      const h = Math.max(v > 0 ? 2 : 0, H - B - y(v));
      return svg("rect", { x: cx + off, y: H - B - h, width: bw, height: h, rx: Math.min(4, bw / 2), class: "dbar " + cls });
    };
    g.append(bar(d.down, -bw - 1, "s-down"), bar(d.up, 1, "s-up"));
    const day = new Date(d.day + "T12:00:00");
    if (i % 5 === 0 || i === days.length - 1) {
      g.append(svg("text", { x: cx, y: H - 8, class: "axis", "text-anchor": "middle" }, day.toLocaleDateString(LANG, { day: "numeric", month: "short" })));
    }
    const hit = svg("rect", { x: cx - slot / 2, y: T, width: slot, height: H - T - B, fill: "transparent" });
    hit.addEventListener("pointerenter", () => {
      tip.replaceChildren(el("div", { class: "muted", text: day.toLocaleDateString(LANG, { weekday: "short", day: "numeric", month: "short" }) }),
        el("div", { class: "stat-down", text: "↓ " + size(d.down) }), el("div", { class: "stat-up", text: "↑ " + size(d.up) }));
      tip.hidden = false;
      const r = g.getBoundingClientRect();
      tip.style.left = Math.min(cx / W * r.width + 12, r.width - 150) + "px";
    });
    hit.addEventListener("pointerleave", () => { tip.hidden = true; });
    g.append(hit);
  });
  box.replaceChildren(g, tip);
}

// ---------- Settings ----------
let presets = { movie: [], series: [] }, prefsLoaded = false, previewTimer = null;
const CUSTOM = "__custom__";

function fillPresets(sel, list, current) {
  sel.replaceChildren(...list.map(p => el("option", { value: p, text: p })),
    el("option", { value: CUSTOM, text: t("set.custom") }));
  sel.value = list.includes(current) ? current : CUSTOM;
}

async function loadSettings() {
  try {
    const r = await api("GET", "/api/v1/preferences");
    presets = r.presets;
    const l = r.preferences.library;
    $("#set-organize").checked = !!l.organize;
    showLibraryOptions();
    $("#set-movies-dir").value = l.movies_dir || "";
    $("#set-series-dir").value = l.series_dir || "";
    $("#set-movie-tmpl").value = l.movie_template;
    $("#set-series-tmpl").value = l.series_template;
    fillPresets($("#set-movie-preset"), presets.movie, l.movie_template);
    fillPresets($("#set-series-preset"), presets.series, l.series_template);
    document.querySelectorAll('input[name="set-title"]').forEach(r => { r.checked = (r.value === "original") === !!l.original_titles; });
    $("#set-share").checked = !!l.share;
    const sp = r.preferences.search;
    $("#set-langs").value = (sp.languages || []).join(", ");
    $("#set-subs").checked = !!sp.subs;
    $("#set-res").value = sp.resolution || "1080p";
    $("#set-maxsize").value = sp.max_size_gb || 0;
    $("#set-nocam").checked = !!sp.hide_cam;
    setCategories(r.preferences.categories);
    renderCategoryEditor();
    prefsLoaded = true;
    preview();
  } catch (err) {
    if (!(err instanceof AuthError)) showMsg($("#lib-msg"), err.message, "bad");
  }
}

// showLibraryOptions shows the folders and templates only while organising
// is on, so nothing looks active when it is not.
function showLibraryOptions() {
  const on = $("#set-organize").checked;
  $("#lib-opts").hidden = !on;
  $("#lib-off").hidden = on;
}
$("#set-organize").addEventListener("change", showLibraryOptions);

function libraryForm() {
  return {
    organize: $("#set-organize").checked,
    movies_dir: $("#set-movies-dir").value.trim(),
    series_dir: $("#set-series-dir").value.trim(),
    movie_template: $("#set-movie-tmpl").value.trim(),
    series_template: $("#set-series-tmpl").value.trim(),
    original_titles: document.querySelector('input[name="set-title"]:checked').value === "original",
    share: $("#set-share").checked,
  };
}

function preview() {
  clearTimeout(previewTimer);
  previewTimer = setTimeout(async () => {
    try {
      const r = await api("POST", "/api/v1/preferences/preview", libraryForm());
      for (const k of ["movie", "series"]) {
        const n = $("#prev-" + k);
        n.textContent = r[k] || r[k + "_error"] || "";
        n.classList.toggle("error", !r[k]);
      }
    } catch { /* shown on save */ }
  }, 250);
}

for (const k of ["movie", "series"]) {
  $("#set-" + k + "-preset").addEventListener("change", e => {
    if (e.target.value !== CUSTOM) $("#set-" + k + "-tmpl").value = e.target.value;
    else $("#set-" + k + "-tmpl").focus();
    preview();
  });
  $("#set-" + k + "-tmpl").addEventListener("input", e => {
    const list = presets[k];
    $("#set-" + k + "-preset").value = list.includes(e.target.value.trim()) ? e.target.value.trim() : CUSTOM;
    preview();
  });
}
document.querySelectorAll('input[name="set-title"]').forEach(r => r.addEventListener("change", preview));

$("#search-prefs").addEventListener("submit", async e => {
  e.preventDefault();
  const msg = $("#search-prefs-msg");
  const search = {
    languages: $("#set-langs").value.split(/[\s,;]+/).filter(Boolean),
    subs: $("#set-subs").checked,
    resolution: $("#set-res").value,
    max_size_gb: Number($("#set-maxsize").value) || 0,
    hide_cam: $("#set-nocam").checked,
  };
  try {
    await api("PUT", "/api/v1/preferences", { search });
    showMsg(msg, t("set.saved"), "ok");
  } catch (err) {
    if (!(err instanceof AuthError)) showMsg(msg, err.message, "bad");
  }
});

$("#lib-form").addEventListener("submit", async e => {
  e.preventDefault();
  const msg = $("#lib-msg");
  try {
    await api("PUT", "/api/v1/preferences", { library: libraryForm() });
    showMsg(msg, t("set.saved"), "ok");
  } catch (err) {
    if (!(err instanceof AuthError)) showMsg(msg, err.message, "bad");
  }
});

// ---------- Categories ----------
// Folders for downloads that are not movies or episodes.
let categories = [];

async function loadCategories() {
  try { setCategories((await api("GET", "/api/v1/preferences")).preferences.categories); } catch { /* none then */ }
}

// setCategories keeps the list and fills the pickers where downloads are
// added (hidden while there are none).
function setCategories(list) {
  categories = list || [];
  for (const sel of [$("#add-cat"), $("#results-cat")]) {
    const v = sel.value;
    sel.replaceChildren(el("option", { value: "", text: t("cat.none") }),
      ...categories.map(c => el("option", { value: c.name, text: c.name })));
    sel.value = categories.some(c => c.name === v) ? v : "";
    sel.hidden = !categories.length;
    sel.setAttribute("aria-label", t("cat.pick"));
  }
}

function categoryRow(c) {
  const name = el("input", { type: "text", class: "cat-name", maxlength: "32", placeholder: t("cat.name"),
    "aria-label": t("cat.name"), autocomplete: "off" });
  const dir = el("input", { type: "text", class: "cat-dir", placeholder: t("cat.dir"),
    "aria-label": t("cat.dir"), autocomplete: "off", spellcheck: "false" });
  const share = el("input", { type: "checkbox", class: "cat-share" });
  name.value = c.name || "";
  dir.value = c.dir || "";
  share.checked = !!c.share;
  const row = el("div", { class: "cat-row" }, name, dir,
    el("label", { class: "inline" }, share, el("span", { text: " " + t("cat.share") })),
    el("button", { type: "button", class: "ghost small", text: t("cat.remove"), onclick: () => row.remove() }));
  return row;
}

function renderCategoryEditor() {
  $("#cat-list").replaceChildren(...categories.map(categoryRow));
}

$("#cat-add").addEventListener("click", () => {
  const row = categoryRow({ share: true });
  $("#cat-list").append(row);
  row.querySelector(".cat-name").focus();
});

$("#cat-form").addEventListener("submit", async e => {
  e.preventDefault();
  const msg = $("#cat-msg");
  const list = [...document.querySelectorAll("#cat-list .cat-row")].map(r => ({
    name: r.querySelector(".cat-name").value.trim(),
    dir: r.querySelector(".cat-dir").value.trim(),
    share: r.querySelector(".cat-share").checked,
  })).filter(c => c.name || c.dir);
  try {
    const r = await api("PUT", "/api/v1/preferences", { categories: list });
    setCategories(r.preferences.categories);
    renderCategoryEditor();
    showMsg(msg, t("set.saved"), "ok");
  } catch (err) {
    if (!(err instanceof AuthError)) showMsg(msg, err.message, "bad");
  }
});

// ---------- Sharing ----------
// The list of shared files: loaded when the tab is open, every 30 s (it
// can be thousands of files), and drawn when it or the filter changes.
let sharedFiles = null, sharedAt = 0;
const sharedShown = 300;

async function loadShared() {
  sharedAt = Date.now();
  try {
    sharedFiles = (await api("GET", "/api/v1/shared")).files || [];
    renderSharedList();
  } catch (e) {
    sharedAt = 0;
  }
}

function renderSharedList() {
  if (!sharedFiles) return;
  $("#sh-title").textContent = t("share.list", { n: sharedFiles.length });
  const q = $("#sh-filter").value.trim().toLowerCase();
  const words = q ? q.split(/\s+/) : [];
  let files = sharedFiles.filter(f => {
    const hay = (f.name + " " + (f.folder || "")).toLowerCase();
    return words.every(w => hay.includes(w));
  });
  const by = $("#sh-sort").value;
  if (by === "uploaded") files.sort((a, b) => b.uploaded - a.uploaded || a.name.localeCompare(b.name));
  else if (by === "size") files.sort((a, b) => b.size - a.size);
  else if (by === "partial") files.sort((a, b) => (b.partial - a.partial) || a.name.localeCompare(b.name));
  const more = $("#sh-more");
  more.hidden = files.length <= sharedShown;
  more.textContent = t("share.more", { a: sharedShown, b: files.length });
  if (!files.length) {
    $("#sh-list").replaceChildren(el("div", { class: "card empty", text: t(sharedFiles.length ? "share.nomatch" : "share.empty") }));
    return;
  }
  $("#sh-list").replaceChildren(...files.slice(0, sharedShown).map(f => {
    const meta = [el("span", { text: size(f.size) }), el("span", { class: "mono", text: f.folder || t("share.downloading") })];
    if (f.uploaded > 0) meta.push(el("span", { text: t("share.sent", { s: size(f.uploaded) }) }));
    const copy = el("button", { class: "icon", text: t("share.copylink") });
    copy.onclick = async () => {
      try { await navigator.clipboard.writeText(f.link); copy.textContent = t("share.copied"); } catch { prompt("ed2k", f.link); }
    };
    return el("div", { class: "card dl" },
      el("div", { class: "dl-head" },
        el("span", { class: "dl-name", text: f.name, title: f.name }),
        el("span", { class: "badge " + (f.partial ? "queued" : "finished"),
          text: f.partial ? t("share.partialparts", { h: f.have, p: f.parts }) : t("share.complete") }),
        el("span", { class: "dl-actions" }, copy)),
      el("div", { class: "dl-meta" }, ...meta));
  }));
}

$("#sh-filter").addEventListener("input", renderSharedList);
$("#sh-sort").addEventListener("change", renderSharedList);

function renderSharing() {
  const sh = status.shared, up = status.upload;
  $("#sh-section").hidden = !sh;
  if (sh && Date.now() - sharedAt > 30000) loadShared();
  $("#slots-title").hidden = !sh || !up;
  if (!sh || !up) {
    $("#sh-files").textContent = "—";
    $("#sh-files-sub").textContent = t("share.off");
    $("#sh-speed").textContent = $("#sh-slots").textContent = "—";
    $("#sh-speed-sub").textContent = $("#sh-slots-sub").textContent = "";
    $("#slots").replaceChildren();
    return;
  }
  $("#sh-files").textContent = sh.files + " · " + size(sh.bytes);
  const sub = [];
  if (sh.partial) sub.push(t("share.partial", { n: sh.partial }));
  if (sh.hashing) sub.push(t("share.hashing", { f: sh.hashing, p: sh.hashed_pct || 0 }));
  if (sh.to_hash) sub.push(t("share.tohash", { n: sh.to_hash }));
  $("#sh-files-sub").textContent = sub.join(" · ");
  $("#sh-speed").textContent = speed(up.speed);
  $("#sh-speed-sub").textContent = t("share.total", { s: size(up.total) }) + " · " +
    (up.limit_kb ? t("share.limit", { s: size(up.limit_kb * 1024) }) : t("share.nolimit"));
  const all = status.totals;
  $("#sh-all").textContent = all ? "↑ " + size(all.uploaded) : "—";
  $("#sh-all-sub").textContent = all ? t("share.since", { d: size(all.downloaded),
    t: new Date(all.since).toLocaleDateString(LANG) }) : "";
  const slots = up.slots || [];
  $("#sh-slots").textContent = slots.length + " / " + up.max_slots;
  $("#sh-slots-sub").textContent = t("share.queue", { n: up.queue });
  if (!slots.length) {
    $("#slots").replaceChildren(el("div", { class: "card empty", text: t("share.none") }));
    return;
  }
  $("#slots").replaceChildren(...slots.map(s => el("div", { class: "card dl" },
    el("div", { class: "dl-head" },
      el("span", { class: "dl-name", text: s.file }),
      el("span", { class: "badge downloading", text: speed(s.speed) })),
    el("div", { class: "dl-meta" },
      el("span", { text: s.name || "?" }),
      el("span", { text: s.addr }),
      el("span", { text: "↑ " + size(s.sent) })))));
}

// ---------- Servers ----------
let serverList = [], serverSort = "users", serverAsc = false, serverCurrent = "", serverPreferred = "";
const compact = new Intl.NumberFormat(LANG, { notation: "compact", maximumFractionDigits: 1 });

$("#chip-server").addEventListener("click", openServers);

async function openServers() {
  const dlg = $("#servers");
  showMsg($("#srv-msg"), "");
  if (!dlg.open) dlg.showModal();
  $("#srv-title").focus({ preventScroll: true });
  await loadServers();
}

async function loadServers() {
  try {
    const r = await api("GET", "/api/v1/servers");
    serverList = r.servers || [];
    serverCurrent = r.current || "";
    serverPreferred = r.preferred || "";
    renderServers();
  } catch (err) {
    if (!(err instanceof AuthError)) showMsg($("#srv-msg"), err.message, "bad");
  }
}

function renderServers() {
  $("#srv-pref").textContent = serverPreferred
    ? t("srv.prefis", { s: (serverList.find(s => s.address === serverPreferred) || {}).name || serverPreferred })
    : t("srv.auto");
  $("#srv-auto").hidden = !serverPreferred;
  const rows = [...serverList].sort((a, b) => {
    const x = serverSort === "name" ? (a.name || a.address).localeCompare(b.name || b.address) : a[serverSort] - b[serverSort];
    return serverAsc ? x : -x;
  });
  $("#srv-table tbody").replaceChildren(...rows.map(s => {
    const current = s.address === serverCurrent, preferred = s.address === serverPreferred;
    return el("tr", { class: current ? "current" : "" },
      el("td", {},
        el("div", { class: "srv-name", text: (preferred ? "★ " : "") + (s.name || s.address) }),
        el("div", { class: "muted small", text: s.address + (s.fails ? " · " + t("srv.fails", { n: s.fails }) : "") })),
      el("td", { class: "num", text: compact.format(s.users), title: s.users.toLocaleString(LANG) }),
      el("td", { class: "num", text: compact.format(s.files), title: s.files.toLocaleString(LANG) }),
      el("td", { class: "act" },
        current ? el("span", { class: "badge finished", text: t("srv.connected") })
          : el("button", { class: "icon", text: t("srv.connect"), onclick: () => connectServer(s) }),
        el("button", { class: "icon", text: preferred ? t("srv.unprefer") : t("srv.prefer"),
          title: t("srv.preferhint"), onclick: () => preferServer(preferred ? "" : s.address) })));
  }));
  document.querySelectorAll("#srv-table th[data-sort]").forEach(th => {
    th.classList.toggle("sorted", th.dataset.sort === serverSort);
    th.classList.toggle("asc", th.dataset.sort === serverSort && serverAsc);
  });
}

document.querySelectorAll("#srv-table th[data-sort]").forEach(th => th.addEventListener("click", () => {
  if (serverSort === th.dataset.sort) serverAsc = !serverAsc;
  else { serverSort = th.dataset.sort; serverAsc = serverSort === "name"; }
  renderServers();
}));

async function connectServer(s) {
  try {
    await api("POST", "/api/v1/servers/connect", { address: s.address });
    showMsg($("#srv-msg"), t("srv.connecting", { s: s.name || s.address }), "ok");
    // The header shows the new server once connected.
    setTimeout(() => { refresh(); loadServers(); }, 4000);
  } catch (err) {
    if (!(err instanceof AuthError)) showMsg($("#srv-msg"), err.message, "bad");
  }
}

async function preferServer(addr) {
  try {
    await api("PUT", "/api/v1/servers/preferred", { address: addr });
    serverPreferred = addr;
    renderServers();
    showMsg($("#srv-msg"), addr ? t("srv.prefsaved") : t("srv.autosaved"), "ok");
    if (addr) setTimeout(() => { refresh(); loadServers(); }, 4000);
  } catch (err) {
    if (!(err instanceof AuthError)) showMsg($("#srv-msg"), err.message, "bad");
  }
}

$("#srv-auto").addEventListener("click", () => preferServer(""));
$("#srv-close").addEventListener("click", () => $("#servers").close());
$("#srv-update").addEventListener("click", async () => {
  const b = $("#srv-update"), msg = $("#srv-msg");
  b.disabled = true;
  msg.replaceChildren(el("span", { class: "spinner" }), t("srv.updating"));
  msg.className = "msg";
  msg.hidden = false;
  try {
    const r = await api("POST", "/api/v1/servers/update");
    showMsg(msg, t("srv.updated", { n: r.servers, new: r.new }), "ok");
    await loadServers();
  } catch (err) {
    if (!(err instanceof AuthError)) showMsg(msg, err.message, "bad");
  } finally {
    b.disabled = false;
  }
});

// ---------- Terms of use ----------
const TERMS_TEXT = TERMS[LANG] || TERMS.en;

function termsAccepted() {
  try { return localStorage.getItem("mymule.terms") === TERMS_VERSION; } catch { return false; }
}

// showTerms opens the terms. First time (mustAccept): accept to go on,
// or decline to log out. Later, from the footer link, just to read them.
function showTerms(mustAccept) {
  const T = TERMS_TEXT, dlg = $("#terms");
  $("#terms-title").textContent = T.title;
  $("#terms-intro").textContent = T.intro;
  $("#terms-items").replaceChildren(...T.items.map(([head, body]) =>
    el("li", {}, el("strong", { text: head }), " " + body)));
  $("#terms-outro").textContent = T.outro;
  $("#terms-accept").textContent = mustAccept ? T.accept : T.close;
  $("#terms-decline").textContent = T.decline;
  $("#terms-decline").hidden = !mustAccept;
  $("#terms-accept").onclick = () => {
    if (mustAccept) {
      try { localStorage.setItem("mymule.terms", TERMS_VERSION); } catch {}
    }
    dlg.close();
  };
  $("#terms-decline").onclick = () => {
    dlg.close();
    logout();
  };
  // Esc would close it without an answer.
  dlg.oncancel = e => { if (mustAccept) e.preventDefault(); };
  dlg.showModal();
  // Start at the top: by default the first button (at the bottom) gets
  // the focus and the dialog scrolls down to it.
  $("#terms-title").focus({ preventScroll: true });
  dlg.scrollTop = 0;
}

$("#terms-link").textContent = TERMS_TEXT.link;
$("#terms-link").addEventListener("click", e => { e.preventDefault(); showTerms(false); });

// ---------- Start ----------
async function start() {
  try {
    if (!(await readStatus())) return;
  } catch (e) {
    if (!(e instanceof AuthError)) {
      $("#login").hidden = false;
      const err = $("#login-error");
      err.textContent = e.message;
      err.hidden = false;
    }
    return;
  }
  $("#login").hidden = true;
  $("#app").hidden = false;
  // The tab in the address (a bookmark, a reload) first, else the last one.
  let tab = location.hash.slice(1);
  if (!TABS.includes(tab)) {
    tab = "downloads";
    try { tab = localStorage.getItem("mymule.tab") || tab; } catch {}
  }
  selectTab(TABS.includes(tab) ? tab : "downloads", "replace");
  startPolling();
  loadWanted();
  loadRatings();
  loadCategories();
  if (!termsAccepted()) showTerms(true);
}

translatePage();
start();

// As an app (PWA): installable, and it opens without a network. Browsers
// only allow it over HTTPS or on this computer.
if ("serviceWorker" in navigator && window.isSecureContext) {
  navigator.serviceWorker.register("/sw.js").catch(() => {});
}

// ---------- Advanced settings (mymule.conf) ----------
const ADV_GROUPS = [
  ["net", ["port", "kad", "kad_port", "ed3k", "ed3k_user_hash", "ed3k_fetch_nodes", "upnp", "obfuscation", "max_conns", "emule_security_only", "server", "kad_nodes_url", "ip_filter_url"]],
  ["dirs", ["temp_dir", "download_dir", "sharing", "share_downloads", "shared_dirs"]],
  ["speed", ["upload_slots", "upload_limit", "download_limit", "schedule_from", "schedule_to", "schedule_upload_limit", "schedule_download_limit"]],
  ["notify", ["notify_urls", "notify_on", "media_server", "media_server_url", "media_server_token"]],
  ["other", ["nick", "tmdb_api_key", "arr_support", "arr_hispashare", "arr_share_days", "search_languages"]],
  ["access", ["api_listen", "api_key", "api_hosts", "network_hosts", "folder_roots", "web_ui"]],
];
let advLoaded = {}; // key -> value as loaded

function renderAdvRouter() {
  const line = $("#adv-router");
  if (!status || !line) return;
  const r = status.router;
  if (!r) line.textContent = t("adv.router.off");
  else if (r.method) line.textContent = t("adv.router.open", { m: r.method, p: (r.ports || []).join(", ") });
  else if (r.error) line.textContent = t("adv.router.fail", { e: r.error });
  else line.textContent = t("adv.router.trying");
}

function advInput(s) {
  const id = "adv-" + s.key;
  const dis = s.locked ? true : undefined;
  if (s.kind === "bool") {
    const box = el("input", { id, type: "checkbox", "data-key": s.key, disabled: dis });
    box.checked = s.value === "true";
    return el("label", { class: "inline" }, box, el("span", { text: t("key." + s.key) }));
  }
  let input;
  if (s.key === "obfuscation") {
    input = el("select", { id, "data-key": s.key, disabled: dis },
      ["true", "required", "false"].map(v => el("option", { value: v, text: t("obf." + v) })));
  } else if (s.key === "media_server") {
    input = el("select", { id, "data-key": s.key, disabled: dis },
      [["", t("ms.none")], ["jellyfin", "Jellyfin"], ["emby", "Emby"], ["plex", "Plex"]].map(([v, n]) => el("option", { value: v, text: n })));
  } else {
    input = el("input", { id, type: s.kind === "int" ? "number" : "text", min: s.kind === "int" ? "0" : undefined,
      autocomplete: "off", spellcheck: "false", "data-key": s.key, disabled: dis,
      // A token is never shown: empty means "keep it".
      placeholder: s.secret ? t(s.set ? "adv.secretset" : "adv.secretnone") : undefined });
  }
  input.value = s.value;
  return el("label", { class: "field" }, el("span", { text: t("key." + s.key) }), input);
}

function advField(s) {
  const hints = [];
  if (s.locked) hints.push(t("adv.locked"));
  if (s.env) hints.push(t("adv.env", { v: "MYMULE_" + s.key.toUpperCase() }));
  hints.push(s.comment.replaceAll("\n", " "));
  if (s.default !== "" && s.default !== s.value) hints.push(t("adv.default", { v: s.default }));
  return el("div", { class: "adv-field" + (s.locked ? " locked" : "") }, advInput(s),
    el("p", { class: "hint", text: hints.join(" ") }));
}

async function loadAdvanced() {
  const box = $("#adv-fields");
  try {
    const r = await api("GET", "/api/v1/settings");
    const byKey = Object.fromEntries(r.settings.map(s => [s.key, s]));
    advLoaded = Object.fromEntries(r.settings.map(s => [s.key, s.value]));
    const used = new Set();
    const groups = ADV_GROUPS.map(([g, keys]) => {
      const list = keys.filter(k => byKey[k]).map(k => { used.add(k); return byKey[k]; });
      if (g === "other") list.push(...r.settings.filter(s => !ADV_GROUPS.some(([, ks]) => ks.includes(s.key))));
      const extra = g === "notify" ? notifyTestRow() : null;
      return el("fieldset", { class: "adv-group" }, el("legend", { text: t("adv.g." + g) }), list.map(advField), extra);
    });
    box.replaceChildren(...groups);
    $("#adv-file").textContent = t("adv.file", { f: r.file });
    renderAdvRouter();
  } catch (err) {
    if (!(err instanceof AuthError)) showMsg($("#adv-msg"), err.message, "bad");
  }
}

// notifyTestRow is the "Test" button of the notifications group.
function notifyTestRow() {
  const out = el("span", { class: "muted" });
  const b = el("button", { type: "button", class: "ghost small", text: t("notify.test"), onclick: async () => {
    b.disabled = true;
    out.textContent = t("notify.testing");
    try {
      const r = await api("POST", "/api/v1/notify/test");
      const word = v => v.startsWith("failed") ? t("notify.failed") : v;
      out.textContent = t("notify.result", { n: word(r.notify), m: word(r.media_server) });
    } catch (err) {
      if (!(err instanceof AuthError)) out.textContent = err.message;
    } finally {
      b.disabled = false;
    }
  } });
  return el("div", { class: "adv-field" }, b, " ", out);
}

$("#adv-toggle").addEventListener("click", () => {
  const body = $("#adv-body");
  body.hidden = !body.hidden;
  $("#adv-toggle").textContent = t(body.hidden ? "adv.show" : "adv.hide");
  if (!body.hidden) loadAdvanced();
});

// ---------- Backup ----------
$("#bk-form").addEventListener("submit", async e => {
  e.preventDefault();
  const msg = $("#bk-msg"), pw = $("#bk-pw").value;
  if (pw.length < 8) return showMsg(msg, t("bk.short"), "bad");
  try {
    const res = await fetch("/api/v1/backup", { method: "POST", credentials: "same-origin",
      headers: { "X-MyMule-UI": "1", "Content-Type": "application/json" }, body: JSON.stringify({ password: pw }) });
    if (res.status === 401) { showLogin(); return; }
    if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error || res.statusText);
    const name = (/filename="([^"]+)"/.exec(res.headers.get("Content-Disposition") || "") || [])[1] || "mymule.mymule-backup";
    const url = URL.createObjectURL(await res.blob());
    const a = el("a", { href: url, download: name });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
    $("#bk-pw").value = "";
    showMsg(msg, t("bk.made"), "ok");
  } catch (err) {
    showMsg(msg, err.message || t("err.network"), "bad");
  }
});

$("#bk-restore").addEventListener("click", () => {
  const msg = $("#bk-msg"), file = $("#bk-file").files[0], pw = $("#bk-rpw").value;
  if (!file || !pw) return showMsg(msg, t("bk.need"), "bad");
  confirmAction(t("bk.confirm"), file.name, t("bk.restorebtn"), async () => {
    try {
      const res = await fetch("/api/v1/restore", { method: "POST", credentials: "same-origin",
        headers: { "X-MyMule-UI": "1", "Content-Type": "application/octet-stream", "X-Backup-Password": pw }, body: file });
      if (res.status === 401) { showLogin(); return; }
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || res.statusText);
      $("#bk-rpw").value = "";
      $("#bk-file").value = "";
      showMsg(msg, t("bk.done", { n: (data.files || []).length, s: data.settings || 0 }), "ok");
    } catch (err) {
      showMsg(msg, err.message || t("err.network"), "bad");
    }
  });
});

$("#adv-form").addEventListener("submit", async e => {
  e.preventDefault();
  const msg = $("#adv-msg");
  const values = {};
  document.querySelectorAll("#adv-fields [data-key]").forEach(n => {
    if (n.disabled) return;
    const v = n.type === "checkbox" ? String(n.checked) : n.value.trim();
    if (v !== advLoaded[n.dataset.key]) values[n.dataset.key] = v;
  });
  if (!Object.keys(values).length) { showMsg(msg, t("adv.nochange"), ""); return; }
  try {
    await api("PUT", "/api/v1/settings", { values });
    Object.assign(advLoaded, values);
    showMsg(msg, t("adv.saved"), "ok");
  } catch (err) {
    if (!(err instanceof AuthError)) showMsg(msg, err.message, "bad");
  }
});
