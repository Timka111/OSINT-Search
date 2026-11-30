# OSINT-Search // Cyber Recon Suite v2.0

Учебный модульный проект на **C++20** с оконным интерфейсом в киберпанк/хакерской стилистике (**Dear ImGui + DirectX 11**) для пассивной разведки по открытым источникам (OSINT).

> **Дисклеймер:** инструмент предназначен исключительно для учебных целей, анализа публичных профилей и собственных тестовых данных. Не выполняет обход авторизаций, капч и не обращается к закрытым базам.

---

## Возможности

1. **`01 // FULL RECON`** — единая строка поиска с автоматическим определением типа цели (`Phone`, `Username`, `Email`, `Domain/IP`) и быстрыми пресетами.
2. **`02 // PHONE INTEL`** — локальный движок разбора номеров:
   - нормализация в E.164, международный и национальный формат;
   - определение страны (90+ кодов), часового пояса, типа линии (`Mobile` / `Fixed-Line` / `Toll-Free`);
   - детальная база операторов и регионов РФ (МТС, МегаФон, Билайн, t2/Tele2, Yota, Т-Мобайл, СберМобайл и городские коды ABC) и СНГ (KZ, BY, UA, UZ);
   - генерация быстрых OSINT-переходов (Telegram, WhatsApp, Viber, Google Dork, Yandex, DuckDuckGo).
3. **`03 // USER HUNTER`** — многопоточный поиск никнейма по **35+ открытым площадкам** и публичным JSON API (GitHub, GitLab, Codeberg, Telegram, VK, Habr, Bluesky, Mastodon, HackerNews, Chess.com, Lichess, Codeforces, HuggingFace, Steam, Keybase, Gravatar и др.) с извлечением метаданных профилей (`OpenGraph`, bio, статистика).
4. **`04 // EMAIL & HASH`** — проверка синтаксиса, одноразовых доменов, DNS-записей `MX / SPF / DMARC` через Windows `DnsQuery_W`, расчет `MD5 / SHA256`, поиск профиля Gravatar и публичных совпадений GitHub.
5. **`05 // NET / WHOIS`** — DNS (`A`, `AAAA`, `MX`, `NS`, `TXT`), GeoIP/ASN, нативный TCP WHOIS-клиент (порт 43 с автоматическим переходом по `refer`) и аудит HTTP Security-заголовков (`HSTS`, `CSP`, `X-Frame-Options`).
6. **`06 // LINK GRAPH`** — интерактивный граф связей найденных объектов с масштабированием, перетаскиванием и переходом по ссылкам.
7. **Экспорт отчетов** — сохранение досье в **HTML** (в темной кибер-теме), **JSON** и **Markdown**.

---

## Портативный запуск (без установки зависимостей)

Готовый автономный исполняемый файл находится в:
- `release/OSINT-Search.exe`

Бинарник скомпилирован со статической линковкой C++/MinGW runtime (`-static -static-libgcc -static-libstdc++`) и использует только встроенные системные библиотеки Windows 10/11 (`WinHTTP`, `DnsAPI`, `WinSock2`, `BCrypt`, `DirectX 11`, `DWM`). Его можно скопировать на любой другой ПК под Windows 10/11 и запускать напрямую.

---

## Сборка из исходников (Windows, CMake + MinGW GCC / MSVC)

```powershell
cmake -S . -B build -G "MinGW Makefiles" -DCMAKE_BUILD_TYPE=Release
cmake --build build -j 8
ctest --test-dir build --output-on-failure
```

Собранный исполняемый файл появится в `build/OSINT-Search.exe`.
При наличии файла `config/platforms.json` рядом с `.exe` приложение автоматически подгрузит пользовательские переопределения и дополнительные площадки.
