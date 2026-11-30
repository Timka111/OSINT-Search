# OSINT-Search // Cyber Recon Suite v2.0

Учебный проект на **C++20** с оконным интерфейсом (**Dear ImGui + DirectX 11**) для комплексного поиска информации по открытым источникам.

---

## Возможности

1. **`01 // FULL RECON`** — единая строка поиска с автоопределением типа цели (`Phone`, `Username`, `Email`, `Domain/IP`, `Image`) и одновременным выполнением нескольких параллельных задач без блокировки интерфейса.
2. **`02 // PHONE INTEL`** — разбор номеров с выбором целевой страны поиска (`Авто`, `Россия`, `Беларусь`, `Украина`, `Казахстан` и др.):
   - нормализация в E.164 (включая локальные номера без кода страны при выбранном регионе, например BY `29...` / `8029...` -> `+375...`, UA `067...` -> `+380...`), международный и национальный формат;
   - 120+ международных кодов стран, полная сетка DEF (900–999) и 65+ городских кодов ABC РФ, региональные и мобильные коды Беларуси, Украины, Казахстана и других стран СНГ;
   - прямые переходы в Telegram, WhatsApp, Viber и региональные поисковые запросы (`avito.ru`, `kufar.by`, `olx.ua`, `olx.kz` и др.).
3. **`03 // USER HUNTER`** — многопоточный поиск никнейма по **70+ открытым площадкам и JSON API** (GitHub, GitLab, Codeberg, Gitea, Dev.to, HackerNews, HuggingFace, DockerHub, Crates.io, RubyGems, npm, StackOverflow, Codeforces, Telegram, VK, OK.ru, Habr, Bluesky, Mastodon, Reddit, Steam, Chess.com, Lichess, Modrinth, Roblox, Mixcloud, Discogs, Duolingo и др.) с извлечением метаданных профилей.
4. **`04 // EMAIL & HASH`** — расширенный анализ e-mail: проверка синтаксиса, канонический адрес и алиасы (`+tag`, Gmail dots), 95+ одноразовых доменов, эвристика имени и вариантов никнеймов, DNS `MX / SPF / DMARC / DKIM / BIMI / MTA-STS`, `MD5 / SHA256`, профиль и привязанные соцсети Gravatar + WebFinger, базы утечек **XposedOrNot** + **LeakCheck** + инфостиллеры **Cavalier**, PGP-серверы (`keys.openpgp.org`, Ubuntu HKP, Proton HKP), GitHub и региональные OSINT-дорки.
5. **`05 // NET / WHOIS`** — DNS (`A`, `AAAA`, `MX`, `NS`, `TXT`), GeoIP/ASN (`ip-api.com` + `ipwho.is`), нативный TCP WHOIS-клиент (порт 43), RDAP JSON, поиск поддоменов в Certificate Transparency (`crt.sh`) и аудит HTTP Security-заголовков.
6. **`06 // PHOTO / CROP`** — анализ изображений и поиск по части фото:
   - загрузка `PNG/JPG/BMP/GIF/TIFF` с выделением произвольной области мышью;
   - извлечение EXIF (камера, ПО, дата, GPS-координаты с ссылками на карты), PNG-тегов и расчет `MD5 / SHA256 / dHash`;
   - обратный поиск по полному фото или выделенному фрагменту через Yandex Images, Google Lens, Bing Visual Search, TinEye и SauceNAO;
   - локальный поиск выделенного фрагмента на изображениях в выбранной папке (multi-scale ZNCC).
7. **`07 // TG RECON`** — анализ профилей и публичных каналов Telegram (`t.me/<username>` и `t.me/s/<username>`): извлечение описания, постов, упомянутых номеров телефонов, e-mail и `@username`, а также генерация дорков для поиска связки `@username + телефон` в открытом вебе.
8. **`08 // LINK GRAPH` & Экспорт** — интерактивный граф связей и экспорт отчетов в **HTML**, **JSON** и **Markdown**.

---

## Портативный запуск

Готовый автономный исполняемый файл:
- `release/OSINT-Search.exe`

Бинарник скомпилирован со статической линковкой C++/MinGW runtime (`-static -static-libgcc -static-libstdc++ -s`) и использует только встроенные системные компоненты Windows 10/11.

---

## Сборка из исходников

```powershell
.\build.bat
```

Или вручную через CMake + Ninja:

```powershell
cmake -S . -B build -G "Ninja" -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_COMPILER="C:/gcc/bin/g++.exe"
cmake --build build -j 8
ctest --test-dir build --output-on-failure
```
