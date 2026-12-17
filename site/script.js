(() => {
  const root = document.documentElement;
  const STORE_THEME = 'fernt.theme';
  const STORE_LANG = 'fernt.lang';
  const originals = new WeakMap();
  const ariaOriginals = new WeakMap();
  let lang = root.lang === 'pl' ? 'pl' : 'en';
  let latestTag = '';
  let parityData = null;
  let releaseData = {};

  const pl = {
    'a11y.skip': 'Przejdź do treści',
    'a11y.nav': 'Nawigacja główna',
    'nav.menu': 'Menu',
    'nav.system': 'System',
    'nav.showcase': 'Galeria',
    'nav.parity': 'Zgodność',
    'nav.channels': 'Kanały',
    'nav.start': 'Szybki start',
    'nav.roadmap': 'Plan rozwoju',
    'nav.docs': 'Dokumentacja',
    'nav.download': 'Pobierz',
    'channels.iso': 'ISO',
    'channels.usb': 'Obraz USB',
    'docs.step': 'Dokumentacja',
    'docs.indexTitle': 'Dokumentacja FerNT',
    'docs.indexIntro': 'Dokumentacja systemu renderowana z markdownowych źródeł w repozytorium (docs/). Wybierz temat — każda strona jest też dostępna jako Markdown na GitHubie.',
    'docs.contents': 'Dokumentacja',
    'docs.research': 'Notatki badawcze',
    'docs.onThisPage': 'Na tej stronie',
    'docs.source': 'Źródło na GitHubie',
    'docs.updated': 'Zaktualizowano',
    'roadmap.step': 'Plan rozwoju',
    'roadmap.title': 'Dokąd zmierza FerNT.',
    'roadmap.intro': 'Trzy horyzonty, w kolejności zależności. Pozycja przechodzi dalej dopiero po spełnieniu kryteriów zakończenia i przejściu suite’ów testowych — pełny plan z linkami do dowodów jest w dokumentacji.',
    'roadmap.nowT': 'Teraz',
    'roadmap.nowH': 'Pierwsze wydanie stabilne',
    'roadmap.nowD': 'Podpisana stabilna kompilacja z czystego tagu, wszystkie suite’y na zielono — potem blokery Steam/CEF: bezpieczny broker pamięci międzyprocesowej, reszta importów delay-load i Zen zwalidowany pod sandboxem FerNT w QEMU.',
    'roadmap.nextT': 'Następnie',
    'roadmap.nextH': 'Głębia: GPU, media, platforma',
    'roadmap.nextD': 'Ścieżka GPU 3D za Direct3D/OpenGL, alfa na piksel w oknach, odtwarzanie H.264/VP9/AV1, prawdziwy port Rust std i bramki wydania przed podpisywaniem.',
    'roadmap.laterT': 'Później',
    'roadmap.laterH': 'Eksploracyjnie',
    'roadmap.laterD': 'Dopiero gdy powyższe będzie udowodnione: joby, tokeny i usługi modelowane uczciwie, bogatsze DirectX i SSPI, .NET oraz decyzja o podpisywaniu Secure Boot.',
    'roadmap.more': 'Przeczytaj pełną roadmapę',
    'nav.support': 'Wesprzyj',
    'controls.theme': 'Motyw',
    'controls.language': 'Język',
    'theme.system': 'Systemowy',
    'theme.light': 'Jasny',
    'theme.dark': 'Ciemny',
    'hero.edition': 'Niezależny system operacyjny x86-64 · MPL-2.0',
    'hero.tagOwn': 'Własny menedżer rozruchu UEFI',
    'hero.tagKernel': 'Jądro i sterowniki w Rust',
    'rail.layers': 'Warstwy',
    'rail.parity': 'Zmierzone pokrycie',
    'rail.inside': 'Raport systemu',
    'rail.showcase': 'Zrzuty ekranu',
    'layers.aria': 'Warstwy systemu',
    'layers.coreTitle': 'Program rozruchowy i jądro',
    'layers.coreSub': 'UEFI → jądro Rust → ring 3',
    'layers.desktopTitle': 'Pulpit PRISM',
    'layers.desktopSub': 'Kompozytor, panel, aplikacje, ustawienia',
    'layers.compatTitle': 'Warstwa Windows',
    'layers.compatSub': 'winrun, PE32+ oraz x86/WoW64',
    'layers.compatX64': 'Pokrycie API x64',
    'layers.compatX86': 'Pokrycie x86 / WoW64',
    'layers.compatStubs': 'Stuby',
    'layers.compatT1': 'relokacje · importy · forwardery',
    'layers.compatT2': 'własne implementacje Win32',
    'layers.compatT3': 'wbudowane forwardery System32',
    'layers.compatT4': 'most x64 i x86',
    'layers.compatMore': 'Zobacz pełny raport Win Parity',
    'schematic.boot': 'Graficzny menedżer rozruchu UEFI',
    'schematic.kernel': 'SMP · paginacja · wywołania systemowe',
    'schematic.desktop': 'Procesy ring 3 i kompozytor',
    'schematic.winrun': 'Programy PE32+ i PE32',
    'parity.consoleStep': 'Zgodność Win',
    'parity.consoleTitle': 'Zgodność z Windows, zmierzona.',
    'parity.consoleIntro': 'Ile API Windows obsługuje winrun, liczone względem tablic eksportów prawdziwej instalacji Windows. Nic tutaj nie jest szacowane.',
    'parity.consolePoint1': 'Tablice eksportów odczytane z Windows 11 build 10.0.26100',
    'parity.consolePoint2': 'Liczą się funkcje zaimplementowane i częściowe; stuby i funkcje zwracające tylko błąd nie',
    'parity.consolePoint3': 'Pokrycie x86 wymaga też działającej sygnatury mostu WoW64',
    'hero.title': 'System operacyjny zbudowany od pierwszego rozruchu.',
    'hero.lead': 'FerNT to niezależny system x86-64 z własnym menedżerem rozruchu UEFI, jądrem, systemami plików, stosem sieciowym, pulpitem PRISM i rozwijaną warstwą zgodności z Windows.',
    'hero.stackOwn': 'Zbudowany na własnym',
    'hero.stackBoot': 'menedżerze rozruchu',
    'hero.stackKernel': 'jądrze',
    'hero.stackDesktop': 'pulpicie',
    'hero.stackAnd': 'i',
    'hero.stackCompat': 'warstwie zgodności z Windows',
    'hero.download': 'Pobierz FerNT',
    'hero.source': 'Kod źródłowy',
    'hero.parity': 'Zgodność Win',
    'hero.quickstart': 'Szybki start',
    'hero.coverage': 'Pokrycie API Windows',
    'hero.release': 'NAJNOWSZE WYDANIE',
    'about.step': 'Idea',
    'about.title': 'Zbudowany z warstw, które możesz prześledzić.',
    'about.intro': 'FerNT zaczyna się od przekazania sterowania przez firmware i rośnie aż do pulpitu. Każda warstwa jest częścią tego samego drzewa źródeł, napisana dla tego systemu, a nie pożyczona z innego systemu operacyjnego.',
    'core.fig1': 'Pulpit PRISM z natywną tapetą, skrótami i paskiem zadań.',
    'core.step': 'Program rozruchowy i jądro',
    'core.title': 'Czysty fundament napisany w Rust.',
    'core.body': 'Graficzny menedżer rozruchu UEFI waliduje i uruchamia jądro. Jądro wykonuje każdy program z harmonogramem SMP, 4-poziomową paginacją, W^X, wywłaszczanymi wątkami, futexami i zwalidowanym ABI wywołań systemowych.',
    'core.point1': 'Graficzny ekran rozruchu UEFI, walidacja jądra i czytelne ekrany błędów',
    'core.point2': 'Wywłaszczany harmonogram, procesy ring 3, futexy i walidacja wskaźników',
    'core.point3': 'Natywny system NTFS, FAT32, tmpfs i devfs',
    'core.point4': 'NVMe, AHCI, VirtIO, pamięć masowa USB i testy w jądrze',
    'core.more': 'Przeczytaj przegląd',
    'desktop.fig': 'Launcher PRISM, natywne aplikacje i skróty na pulpicie.',
    'desktop.step': 'Pulpit PRISM',
    'desktop.title': 'Pulpit, w którym czujesz się jak w domu.',
    'desktop.body': 'PRISM to kompozytor działający jak zwykły proces, z panelem, menu startowym, szybkimi ustawieniami, powiadomieniami i natywnymi narzędziami do plików, pisania, ustawień, monitorowania i informacji o systemie.',
    'desktop.point1': 'Launcher, panel, pływający dock, powiadomienia i skróty na pulpicie',
    'desktop.point2': 'Files, AXIS Terminal, edytor tekstu, Ustawienia, Menedżer zadań i Informacje o systemie',
    'desktop.point3': 'Jasny i ciemny wygląd, szybkie ustawienia i sterowanie Wi-Fi',
    'desktop.point4': 'FerNT Setup do instalacji na dysk z systemu live',
    'desktop.more': 'Więcej zrzutów ekranu',
    'parity.panelTitle': 'Zmierzone względem Windows 11',
    'parity.loading': 'ładowanie',
    'parity.noscript': 'Włącz JavaScript, aby wczytać zmierzone dane zgodności Win.',
    'parity.step': 'Zgodność z Windows',
    'parity.title': 'Programy Windows, wciąż w drodze.',
    'parity.body': 'Warstwa winrun uruchamia programy PE32+ oraz 32-bitowe PE32 z własnymi implementacjami ntdll, kernel32, user32, gdi32, comdlg32, shell32, Winsock, Crypt32 i innych. Działa na niej przeglądarka Zen Browser dla Windows.',
    'parity.point1': 'Prawdziwy loader PE z relokacjami, importami, forwardowaniem, zestawami API, PEB/TEB i TLS',
    'parity.point2': 'Most x64 i x86/WoW64 dla instalatorów i starszych aplikacji Windows',
    'parity.point3': 'Pokrycie liczone względem tablic eksportów Windows 11; bez szacunków',
    'parity.point4': 'Podpisane aktualizacje i pakiety weryfikowane na urządzeniu',
    'parity.more': 'Jak mierzymy zgodność Win',
    'inside.title': 'Wnętrze FerNT.',
    'inside.intro': 'Z czego zbudowany jest system dziś. Każda pozycja znajduje się w drzewie źródeł i w kompilacjach na stronie wydań.',
    'inside.f1t': 'Program rozruchowy i jądro',
    'inside.f1d': 'Własny graficzny menedżer rozruchu UEFI i własne jądro z harmonogramem SMP, 4-poziomową paginacją, W^X, wywołaniami systemowymi, wątkami i futexami.',
    'inside.f2t': 'Pamięć masowa',
    'inside.f2d': 'Natywny system NTFS, FAT32, tmpfs, devfs, GPT, NVMe, AHCI, VirtIO i pamięć masowa USB. Starszy ext4 jest opcjonalny i tylko do odczytu.',
    'inside.f3t': 'Sieć',
    'inside.f3d': 'Ethernet, ARP, IPv4, ICMP, DHCP, DNS, UDP i TCP z gniazdami w ring 3, pobieraniem HTTPS i Wi-Fi z WPA2.',
    'inside.f4t': 'Pulpit PRISM',
    'inside.f4d': 'Kompozytor z panelem, menu startowym, szybkimi ustawieniami, powiadomieniami, skrótami na pulpicie i natywnymi aplikacjami.',
    'inside.f5t': 'Programy Windows',
    'inside.f5d': 'winrun uruchamia programy PE32+ i PE32 z własnymi implementacjami Win32; działają na nim Zen Browser dla Windows oraz instalatory.',
    'inside.f6t': 'Sprzęt i aktualizacje',
    'inside.f6d': 'Natywne sterowniki oraz sterowniki OpenBSD dla Ethernetu, Wi-Fi i dźwięku; dane baterii, zasilacza i termiki z ACPI; podpisane aktualizacje Ed25519 weryfikowane na urządzeniu.',
    'showcase.step': 'Bliżej',
    'showcase.title': 'Prawdziwe ekrany działającego systemu.',
    'showcase.intro': 'Zrzuty z działającego pulpitu FerNT i jego natywnych aplikacji.',
    'showcase.filesLabel': 'Files',
    'showcase.filesTitle': 'Natywny menedżer plików',
    'showcase.termLabel': 'AXIS Terminal',
    'showcase.termTitle': 'Natywna powłoka i terminal',
    'showcase.settingsLabel': 'Ustawienia',
    'showcase.settingsTitle': 'Wygląd, sieć i system',
    'showcase.taskLabel': 'Menedżer zadań',
    'showcase.taskTitle': 'CPU, pamięć i procesy',
    'showcase.setupLabel': 'FerNT Setup',
    'showcase.setupTitle': 'Instalacja na dysk z systemu live',
    'showcase.lightLabel': 'Jasny motyw',
    'showcase.lightTitle': 'Inny nastrój, ten sam system',
    'channels.title': 'Wybierz tempo wydań.',
    'channels.intro': 'Każda kompilacja nosi informację o kanale w znaku wodnym pulpitu, informacjach o systemie i nazwie obrazu.',
    'channels.canary': 'Rolling podgląd najnowszych zmian z gałęzi <code>canary</code>.',
    'channels.devName': 'Developer Edition',
    'channels.dev': 'Kompilacje rolling z gałęzi <code>dev</code> z pełną diagnostyką.',
    'channels.beta': 'Kompilacje rolling z gałęzi <code>beta</code> oraz oznaczone wersje <code>v*-beta*</code> przed kolejnym kamieniem milowym.',
    'channels.previewName': 'Release Preview',
    'channels.preview': 'Kompilacje rolling z gałęzi <code>preview</code> oraz późne kandydatury z tagów <code>v*-preview*</code> i <code>v*-rc*</code>.',
    'channels.releaseName': 'Wydanie',
    'channels.release': 'Podpisane stabilne wydania z czystych tagów <code>v*</code>, z minimalnym narzutem.',
    'channels.rolling': 'Rolling',
    'channels.stable': 'Stabilne',
    'start.step': 'Wypróbuj',
    'start.title': 'Ciekawość dobrze Ci pasuje.',
    'start.intro': 'Wypróbuj system live na komputerze x86-64 z UEFI lub w QEMU. FerNT jest aktywnie rozwijany, więc sprawdź dokumentację, aby poznać aktualne wsparcie sprzętu.',
    'start.download': 'Zobacz najnowsze wydanie',
    'start.readme': 'Przeczytaj README',
    'start.s1t': 'Pobierz obraz',
    'start.s1d': 'Pobierz obraz USB live z najnowszego wydania.',
    'start.s2t': 'Zapisz i uruchom',
    'start.s2d': 'Zapisz obraz na nośniku USB i uruchom komputer z UEFI oraz wyłączonym Secure Boot.',
    'start.s3t': 'Poznaj FerNT',
    'start.s3d': 'Wypróbuj pulpit live. Jeśli wybierzesz instalację, Setup usunie dane z wybranego dysku.',
    'start.note': 'Zapisanie obrazu usuwa dane z docelowego nośnika USB. Przed rozpoczęciem sprawdź README.',
    'join.step': 'Otwarte z natury',
    'join.title': 'Jest jeszcze co budować.',
    'join.body': 'FerNT to wolne oprogramowanie na licencji MPL-2.0 tworzone otwarcie. Śledź prace, zgłoś problem lub dodaj swój kawałek przyszłości.',
    'join.github': 'Zobacz na GitHubie',
    'join.issues': 'Zgłoś problem',
    'join.sponsor': 'Wesprzyj FerNT',
    'footer.tagline': 'Niezależny system operacyjny.<br>Dla ciekawych świata.',
    'footer.explore': 'Odkrywaj',
    'footer.releases': 'Pobieranie',
    'footer.roadmap': 'Plan rozwoju',
    'footer.docs': 'Dokumentacja',
    'footer.project': 'Projekt',
    'footer.contribute': 'Współtwórz',
    'footer.issues': 'Problemy',
    'footer.license': 'Licencja MPL-2.0',
    'footer.trademark': 'Znak towarowy i zasoby',
    'footer.support': 'Wsparcie',
    'footer.status': 'Status projektu',
    'footer.copyright': '© FerNT contributors · Zasoby: wszelkie prawa zastrzeżone',
    'footer.top': 'Na górę',
    'footer.microsoft': 'Windows jest znakiem towarowym grupy Microsoft. FerNT jest niezależny i nie jest powiązany z Microsoft ani przez niego popierany.'
  };

  const dynamic = {
    en: {
      parityX64: 'x64 COVERAGE',
      parityX86: 'x86 / WOW64',
      parityBehaviour: 'BEHAVIOUR (x64)',
      parityStubs: 'STUBS',
      exportsNote: (n, total) => `${n} of ${total} exports`,
      checksNote: (ok, programs) => `${ok} checks passed, ${programs} test programs`,
      notMeasured: 'not measured',
      stubsNote: (errorOnly, unknown) => `${errorOnly} error-only, ${unknown} unknown`,
      tableX64: 'LARGEST DLLS, x64',
      tableX86: 'LARGEST DLLS, x86 / WOW64',
      parityNote: (when, commit, windows) => `Scanned ${when} at commit ${commit} against Windows ${windows}. Coverage is the share of Windows exports that exist in FerNT as real code (implemented or partial); stubs, error-only functions and unknown never count. Behavioural parity counts only functions exercised by a passing test.`,
      release: 'LATEST RELEASE',
      notPublished: 'not published yet'
    },
    pl: {
      parityX64: 'POKRYCIE x64',
      parityX86: 'x86 / WOW64',
      parityBehaviour: 'ZACHOWANIE (x64)',
      parityStubs: 'STUBY',
      exportsNote: (n, total) => `${n} z ${total} eksportów`,
      checksNote: (ok, programs) => `${ok} testów przeszło, ${programs} programów testowych`,
      notMeasured: 'nie zmierzono',
      stubsNote: (errorOnly, unknown) => `${errorOnly} tylko błąd, ${unknown} nieznane`,
      tableX64: 'NAJWIĘKSZE DLL, x64',
      tableX86: 'NAJWIĘKSZE DLL, x86 / WOW64',
      parityNote: (when, commit, windows) => `Skan ${when}, commit ${commit}, względem Windows ${windows}. Pokrycie to udział eksportów Windows istniejących w FerNT jako prawdziwy kod (zaimplementowane lub częściowe); stuby, funkcje zwracające tylko błąd i nieznane nigdy się nie liczą. Zgodność zachowania liczy tylko funkcje sprawdzone przez przechodzący test.`,
      release: 'NAJNOWSZE WYDANIE',
      notPublished: 'jeszcze niedostępne'
    }
  };

  const $ = id => document.getElementById(id);

  function setTheme(choice) {
    const value = ['system', 'light', 'dark'].includes(choice) ? choice : 'system';
    const resolved = value === 'system'
      ? (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light')
      : value;
    root.dataset.theme = resolved;
    root.dataset.bsTheme = resolved;
    localStorage.setItem(STORE_THEME, value);
    const select = $('theme-choice');
    if (select) select.value = value;
    const meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.content = resolved === 'dark' ? '#07111f' : '#eef4fb';
  }

  function saveOriginal(el) {
    if (!originals.has(el)) originals.set(el, el.innerHTML);
    if (el.hasAttribute('data-i18n-aria') && !ariaOriginals.has(el)) {
      ariaOriginals.set(el, el.getAttribute('aria-label') || '');
    }
  }

  function applyLang(next) {
    lang = next === 'pl' ? 'pl' : 'en';
    root.lang = lang;
    localStorage.setItem(STORE_LANG, lang);
    const select = $('language-choice');
    if (select) select.value = lang;
    for (const el of document.querySelectorAll('[data-i18n]')) {
      saveOriginal(el);
      const key = el.dataset.i18n;
      if (lang === 'pl' && pl[key] !== undefined) {
        el.innerHTML = pl[key];
      } else {
        el.innerHTML = originals.get(el);
      }
    }
    for (const el of document.querySelectorAll('[data-i18n-aria]')) {
      saveOriginal(el);
      const key = el.dataset.i18nAria;
      if (lang === 'pl' && pl[key] !== undefined) {
        el.setAttribute('aria-label', pl[key]);
      } else {
        el.setAttribute('aria-label', ariaOriginals.get(el));
      }
    }
    renderParity();
    renderRelease();
    renderDownloads();
  }

  function renderRelease() {
    const el = $('release-label');
    if (!el) return;
    const prefix = dynamic[lang].release;
    el.textContent = latestTag ? `${prefix} ${latestTag}` : prefix;
  }

  function fmtSize(bytes) {
    if (!bytes) return '';
    const mb = bytes / 1048576;
    return mb >= 1024 ? `${(mb / 1024).toFixed(2)} GB` : `${mb.toFixed(1)} MB`;
  }

  // Direct ISO/USB links per release channel. The static hrefs in the HTML
  // already point at the rolling tags; the API response replaces them with
  // the exact current assets and fills in tag, ISO size and publish date.
  function renderDownloads() {
    document.querySelectorAll('[data-download]').forEach(a => {
      const rel = releaseData[a.dataset.download];
      if (!rel) return;
      if (rel.unavailable) {
        a.href = 'https://github.com/FerNT-OS/FerNT/releases';
        return;
      }
      const asset = rel.assets.find(x => x.name.toLowerCase().endsWith(a.dataset.kind === 'iso' ? '.iso' : '.img'));
      if (asset && asset.browser_download_url) a.href = asset.browser_download_url;
    });
    document.querySelectorAll('[data-download-meta]').forEach(el => {
      const rel = releaseData[el.dataset.downloadMeta];
      if (!rel) return;
      if (rel.unavailable) {
        el.textContent = dynamic[lang].notPublished;
        return;
      }
      const iso = rel.assets.find(x => x.name.toLowerCase().endsWith('.iso'));
      const parts = [];
      if (rel.tag_name) parts.push(rel.tag_name);
      if (iso) parts.push(fmtSize(iso.size));
      if (rel.published_at) {
        parts.push(new Date(rel.published_at).toLocaleDateString(lang === 'pl' ? 'pl-PL' : 'en-GB', { day: 'numeric', month: 'short', year: 'numeric' }));
      }
      el.textContent = parts.join(' \u00b7 ');
    });
  }

  function renderParity() {
    const cards = $('parity-cards');
    const tables = $('parity-tables');
    const note = $('parity-note');
    const d = parityData;
    const text = dynamic[lang];
    if (!d) {
      if (note) note.textContent = '';
      return;
    }
    const pct = v => (v === null || v === undefined) ? 'n/a' : Number(v).toFixed(1) + '%';
    const card = (key, value, small) => `<div class="parity-card"><span class="parity-key">${key}</span><strong>${value}</strong><small>${small}</small></div>`;
    if (cards) {
      cards.innerHTML =
        card(text.parityX64, pct(d.x64.coverage), text.exportsNote(d.x64.implemented + d.x64.partial, d.x64.reference_exports)) +
        card(text.parityX86, pct(d.x86.coverage), text.exportsNote(d.x86.implemented + d.x86.partial, d.x86.reference_exports)) +
        card(text.parityBehaviour, pct(d.x64.behaviour), d.tests ? text.checksNote(d.tests.checks_ok, d.tests.programs) : text.notMeasured) +
        card(text.parityStubs, String(d.x64.stubs + d.x86.stubs), text.stubsNote(d.x64.unsupported + d.x86.unsupported, d.x64.unknown + d.x86.unknown));
    }
    const table = (title, a) => `<div class="parity-table"><h3>${title}</h3>` + a.dlls.map(x =>
      `<div class="parity-row"><span>${x.dll}</span><span class="parity-bar"><i style="width:${Math.min(100, x.coverage)}%"></i></span><span>${pct(x.coverage)}</span></div>`).join('') + '</div>';
    if (tables) tables.innerHTML = table(text.tableX64, d.x64) + table(text.tableX86, d.x86);
    if (note) note.textContent = text.parityNote(d.generated.slice(0, 10), d.commit, d.windows);
    const heroCoverage = $('hero-coverage');
    const bar = $('hero-x64-bar');
    const x64 = $('hero-x64-value');
    const x86 = $('hero-x86-value');
    if (heroCoverage) heroCoverage.textContent = pct(d.x64.coverage);
    if (bar) bar.style.width = `${Math.max(0, Math.min(100, d.x64.coverage))}%`;
    if (x64) x64.textContent = pct(d.x64.coverage);
    if (x86) x86.textContent = pct(d.x86.coverage);
    const compatX64 = $('compat-x64');
    const compatX86 = $('compat-x86');
    const compatStubs = $('compat-stubs');
    const scanDate = $('parity-scan-date');
    if (compatX64) compatX64.textContent = pct(d.x64.coverage);
    if (compatX86) compatX86.textContent = pct(d.x86.coverage);
    if (compatStubs) compatStubs.textContent = String(d.x64.stubs + d.x86.stubs);
    if (scanDate) scanDate.textContent = d.generated.slice(0, 10);
  }

  // Navigation drawer.
  const navToggle = $('nav-toggle');
  const nav = $('site-nav');
  function setNav(open) {
    if (!nav || !navToggle) return;
    nav.classList.toggle('is-open', open);
    navToggle.setAttribute('aria-expanded', open ? 'true' : 'false');
  }
  if (navToggle && nav) {
    navToggle.addEventListener('click', () => setNav(!nav.classList.contains('is-open')));
    nav.addEventListener('click', event => {
      if (event.target instanceof Element && event.target.closest('a')) setNav(false);
    });
    document.addEventListener('keydown', event => {
      if (event.key === 'Escape' && nav.classList.contains('is-open')) {
        setNav(false);
        navToggle.focus();
      }
    });
    window.addEventListener('resize', () => {
      if (window.innerWidth > 1120) setNav(false);
    });
  }

  // Theme and language controls.
  const themeChoice = $('theme-choice');
  if (themeChoice) {
    themeChoice.value = localStorage.getItem(STORE_THEME) || 'system';
    themeChoice.addEventListener('change', () => setTheme(themeChoice.value));
    matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => {
      if ((localStorage.getItem(STORE_THEME) || 'system') === 'system') setTheme('system');
    });
  }
  const languageChoice = $('language-choice');
  if (languageChoice) {
    languageChoice.value = lang;
    languageChoice.addEventListener('change', () => applyLang(languageChoice.value));
  }

  // Layer deck tabs.
  const tabs = [...document.querySelectorAll('[data-layer-tab]')];
  const panels = [...document.querySelectorAll('.layer-panel')];
  function selectLayer(name, focus) {
    for (const tab of tabs) {
      const active = tab.dataset.layerTab === name;
      tab.classList.toggle('is-active', active);
      tab.setAttribute('aria-selected', active ? 'true' : 'false');
      tab.tabIndex = active ? 0 : -1;
      if (active && focus) tab.focus();
    }
    for (const panel of panels) {
      const active = panel.id === `panel-${name}`;
      panel.classList.toggle('is-active', active);
      panel.hidden = !active;
    }
  }
  if (tabs.length) {
    tabs.forEach((tab, index) => {
      tab.addEventListener('click', () => selectLayer(tab.dataset.layerTab, false));
      tab.addEventListener('keydown', event => {
        if (event.key !== 'ArrowDown' && event.key !== 'ArrowUp' && event.key !== 'ArrowLeft' && event.key !== 'ArrowRight') return;
        event.preventDefault();
        const dir = event.key === 'ArrowDown' || event.key === 'ArrowRight' ? 1 : -1;
        const next = tabs[(index + dir + tabs.length) % tabs.length];
        selectLayer(next.dataset.layerTab, true);
      });
    });
  }

  applyLang(lang);

  // Latest release label.
  fetch('https://api.github.com/repos/FerNT-OS/FerNT/releases/latest', { headers: { Accept: 'application/vnd.github+json' } })
    .then(response => response.ok ? response.json() : Promise.reject())
    .then(release => {
      if (typeof release.tag_name === 'string' && /^v?[0-9]+(?:\.[0-9]+){1,3}$/.test(release.tag_name)) {
        latestTag = release.tag_name.toUpperCase();
        renderRelease();
      }
    }).catch(() => {});

  // Channel ISO/USB downloads (stable = latest release, the rest are the
  // rolling <channel>-latest pre-releases).
  const channelTags = { canary: 'canary-latest', dev: 'dev-latest', beta: 'beta-latest', preview: 'preview-latest' };
  const releaseRequests = [['release', 'https://api.github.com/repos/FerNT-OS/FerNT/releases/latest']];
  for (const [channel, tag] of Object.entries(channelTags)) {
    releaseRequests.push([channel, `https://api.github.com/repos/FerNT-OS/FerNT/releases/tags/${tag}`]);
  }
  Promise.allSettled(releaseRequests.map(([channel, url]) =>
    fetch(url, { headers: { Accept: 'application/vnd.github+json' } })
      .then(response => {
        if (response.ok) return response.json();
        // A channel that has never been published (yet) has no release to
        // link to: point at the releases list instead of a 404 asset URL.
        if (response.status === 404) releaseData[channel] = { unavailable: true };
        return Promise.reject();
      })
      .then(release => {
        if (release && Array.isArray(release.assets)) releaseData[channel] = release;
      })
  )).then(renderDownloads).catch(() => {});

  // Measured Win Parity numbers written by scripts/site-winparity.py.
  // (Documentation pages live under docs/, one level down.)
  fetch((location.pathname.includes('/docs/') ? '../' : '') + 'winparity.json')
    .then(response => response.ok ? response.json() : Promise.reject())
    .then(data => {
      parityData = data;
      renderParity();
    })
    .catch(() => {
      const cards = $('parity-cards');
      if (cards) cards.textContent = lang === 'pl' ? 'Nie udało się wczytać danych Win Parity. Odśwież stronę.' : 'Win Parity data could not be loaded. Please refresh the page and try again.';
    });
})();
