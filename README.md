# OSINT-Search

Нативное десктопное приложение на **C++20** (**Dear ImGui + DirectX 11**) для сбора и анализа информации из открытых источников по номеру телефона, никнейму, e-mail, домену/IP, Telegram и изображениям.

---

## Возможности

1. **`01 // FULL RECON`** — единая строка ввода с автоопределением типа цели (`Phone`, `Username`, `Email`, `Domain/IP`, `Telegram`, `Image`), выбором целевой страны поиска, быстрыми пресетами и параллельным запуском нескольких задач без блокировки интерфейса.
2. **`02 // PHONE INTEL`** — разбор и нормализация телефонных номеров:
   - форматы E.164, международный и национальный вид;
   - распознавание локальных номеров без кода страны с учетом выбранного региона (`Россия`, `Беларусь`, `Украина`, `Казахстан`, `Узбекистан`, `Польша`, `Германия` и др.);
   - 120+ международных кодов, полная таблица кодов DEF (900–999) и городских кодов ABC РФ, а также операторы и регионы СНГ (BY, UA, KZ, UZ, AZ, AM, GE, KG);
   - быстрые переходы в Telegram, WhatsApp, Viber и региональные поисковые запросы (`avito.ru`, `kufar.by`, `onliner.by`, `olx.ua`, `olx.kz` и др.).
3. **`03 // USER HUNTER`** — многопоточный поиск никнейма по **70+ открытым площадкам и публичным JSON API** (GitHub, GitLab, Codeberg, Gitea, Dev.to, HackerNews, HuggingFace, DockerHub, Crates.io, RubyGems, npm, StackOverflow, Codeforces, Telegram, VK, OK.ru, Habr, Bluesky, Mastodon, Reddit, Steam, Chess.com, Lichess, Modrinth, Roblox, Mixcloud, Discogs, Duolingo и др.) с извлечением метаданных профилей. Поддерживается расширение списка через `config/platforms.json`.
4. **`04 // EMAIL & HASH`** — комплексный анализ почтового адреса:
   - проверка синтаксиса, снятие `+tag`/точек Gmail (канонический адрес), 95+ одноразовых доменов, эвристика имени и вариантов никнеймов;
   - расчет `MD5 / SHA256`, DNS-инфраструктура (`A`, `MX`, `SPF`, `DMARC`, 17 селекторов `DKIM`, `BIMI`, `MTA-STS`);
   - профили и привязанные соцсети через **Gravatar** и **WebFinger**, поиск совпадений на **GitHub**;
   - проверка по базам утечек **XposedOrNot**, **LeakCheck** и журналам инфостиллеров **HudsonRock Cavalier**;
   - поиск открытых ключей на **keys.openpgp.org**, **Ubuntu Keyserver (HKP)** и **Proton HKP**.
5. **`05 // NET / WHOIS`** — DNS (`A`, `AAAA`, `MX`, `NS`, `TXT`), GeoIP/ASN (`ip-api.com`, `ipwho.is`), нативный TCP WHOIS-клиент (порт 43), RDAP JSON, поиск поддоменов в логах Certificate Transparency (`crt.sh`) и аудит HTTP Security-заголовков (`HSTS`, `CSP`, `X-Frame-Options` и др.).
6. **`06 // PHOTO / CROP`** — анализ изображений и поиск по фрагменту:
   - загрузка `PNG/JPG/BMP/GIF/TIFF` (проводник, перетаскивание в окно, вставка из буфера обмена) и интерактивное выделение области мышью;
   - извлечение EXIF-тегов (камера, ПО, дата съемки, GPS-координаты с переходом на карты), тегов PNG и хешей `MD5 / SHA256 / dHash`;
   - обратный поиск полного фото или выделенного фрагмента через Yandex Images, Google Lens, Bing Visual Search, TinEye и SauceNAO;
   - локальный поиск выделенного фрагмента по изображениям в выбранной папке (multi-scale ZNCC).
7. **`07 // TG RECON`** — анализ профилей и публичных каналов Telegram (`t.me/<username>` и `t.me/s/<username>`): извлечение описания, последних публикаций, номеров телефонов, e-mail, упоминаний `@username` и региональных дорков.
8. **`08 // GEOINT / SUN`** — геолокация любого места по фото и минимальным данным:
   - солнечная хронолокация по 3 точкам любого вертикального объекта (здание, столб, предмет) или отношению высоты к тени `H:L` + времени UTC/азимуту (дуга равных высот, подбор подходящих городов мира и СНГ, мини-карта и ссылка на `SunCalc 3D`);
   - встроенное распознавание надписей и вывесок (WinRT OCR), автоопределение страны/города по найденным номерам телефонов и доменам, оценка цветовой температуры освещения;
   - универсальный поиск ориентиров, улиц и зданий рядом через OpenStreetMap (**Nominatim** + **Photon Reverse**) и **Wikipedia GeoSearch**;
   - прямые ссылки на **Google Maps**, **Street View**, **Yandex Maps**, **2GIS** и обратный визуальный поиск фрагмента.
9. **`09 // LINK GRAPH` и экспорт отчетов** — интерактивный граф связей между найденными объектами и сохранение досье в **HTML**, **JSON** и **Markdown**.

---

## Портативный запуск

Автономный исполняемый файл находится в каталоге:
- `release/OSINT-Search.exe`

Бинарник собран со статической линковкой runtime (`-static -static-libgcc -static-libstdc++ -s`) и использует только стандартные системные компоненты Windows 10/11 (`WinHTTP`, `DnsAPI`, `WinSock2`, `BCrypt`, `DirectX 11`, `DWM`, `GDI+`, `WIC`). Для работы на другом ПК достаточно перенести один `.exe` (при необходимости вместе с `config/platforms.json`).

---

## Сборка из исходников (Windows)

Требуется CMake 3.20+, компилятор C++20 (MinGW GCC или MSVC) и опционально Ninja:

```powershell
.\build.bat
```

Либо вручную через CMake + Ninja:

```powershell
cmake -S . -B build -G "Ninja" -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_COMPILER="C:/gcc/bin/g++.exe"
cmake --build build -j 8
ctest --test-dir build --output-on-failure
```

Собранный бинарник и тесты размещаются в `build/`. Для обновления портативной версии скопируйте `build/OSINT-Search.exe` в `release/OSINT-Search.exe`.
