# ru-clean-geodata

Автоматическая ежедневная сборка очищенных баз `geosite_RU_clean.dat` (`category-ru-no-block`) и `geoip_RU_clean.dat` (`ru-no-block`) для **Xray-core / LucX-UI** на основе `runetfreedom/russia-v2ray-rules-dat`.

Вместо дублирования тяжёлых правил `ru-blocked` перед `direct` в маршрутизации Xray, этот репозиторий заранее вычитает заблокированные категории и ваши домены/CIDR на стороне GitHub Actions, а Xray сам обновляет готовые `.dat` по HTTPS **без перезапуска**.

## Как работает вычитание

### GeoSite (`category-ru-no-block`)
1. Берёт все правила из `include_categories` (`category-ru`) + `include_domains`.
2. Собирает все исключения из `exclude_categories` (`ru-blocked`) + `exclude_domains`.
3. **Динамическое исключение родительских `domain:` и TLD-правил** (`auto_strip_conflicting_ancestors: true`):
   - Считывает все суффиксы (включая домены верхнего уровня) из фактически исключённых доменов.
   - Удаляет из `category-ru` **только те** `domain:` / `keyword:` / `regexp:` правила, которые совпали бы с хотя бы одним исключённым доменом.
   - Пример: если в `ru-blocked` есть `.ru`-домены, `domain:ru` удаляется автоматически; если в `ru-blocked` нет ни одного `.xn--p1ai` (`.рф`), то `domain:xn--p1ai` **остаётся** в `category-ru-no-block`.
4. Дедуплицирует, сортирует и проверяет готовый `.dat`, гарантируя **0 утечек** исключённых доменов в `direct`.

### GeoIP (`ru-no-block`)
1. Берёт все IPv4/IPv6 префиксы из `include_categories` (`ru`) + `include_cidrs`.
2. Точно вычитает побитово все префиксы из `exclude_categories` (`ru-blocked`, `ru-blocked-community`, `telegram`) + `exclude_cidrs` (если из `/16` вычитается `/24`, сеть корректно разрезается на подсети, а смежные блоки схлопываются).
3. Сортирует и проверяет готовый `.dat` на **0 пересечений** с исключёнными IP.

## Как менять исключения без SSH

1. Откройте [config.json](config.json) прямо в веб-интерфейсе GitHub и нажмите иконку карандаша (**Edit**).
2. Отредактируйте `exclude_domains` / `exclude_categories` / `exclude_cidrs` (или `include_*` / `force_include_*`).
   - Формат доменов: `domain:example.com` (домен + поддомены), `full:example.com` (точное совпадение), `keyword:...`, `regexp:...`.
3. Нажмите **Commit changes** — GitHub Actions автоматически пересоберёт базы и опубликует новый релиз за ~20–30 секунд (в репозитории автоматически хранятся 5 последних релизов, а постоянные ссылки `/releases/latest/download/...` всегда указывают на самый свежий; подробный отчёт о том, какие домены/TLD были удалены или сохранены, смотрите в описании релиза и в Summary воркфлоу).

## Подключение в LucX-UI (Автообновление Geodata)

Постоянные HTTPS-ссылки:
- **GeoSite:** `https://github.com/Aitamij/ru-clean-geodata/releases/latest/download/geosite_RU_clean.dat` → файл `geosite_RU_clean.dat`
- **GeoIP:** `https://github.com/Aitamij/ru-clean-geodata/releases/latest/download/geoip_RU_clean.dat` → файл `geoip_RU_clean.dat`

1. Один раз скачайте оба файла в папку `bin/` панели (чтобы они уже существовали на диске, как требует Xray):
   ```bash
   curl -fsSL -o /usr/local/x-ui/bin/geosite_RU_clean.dat https://github.com/Aitamij/ru-clean-geodata/releases/latest/download/geosite_RU_clean.dat
   curl -fsSL -o /usr/local/x-ui/bin/geoip_RU_clean.dat https://github.com/Aitamij/ru-clean-geodata/releases/latest/download/geoip_RU_clean.dat
   ```
   *(Уточните путь к вашей папке `bin/`, если панель установлена в другой каталог.)*
2. В панели откройте **Настройки Xray → Автообновление Geodata** и добавьте обе ссылки и имена файлов.
3. В правилах маршрутизации Xray вместо блоков `ru-blocked` + `category-ru` + `geoip_RU:ru` используйте всего **2 правила в `direct`** перед вашими catch-all выходами:
   - `ip`: `ext:geoip_RU_clean.dat:ru-no-block` → `direct`
   - `domain`: `ext:geosite_RU_clean.dat:category-ru-no-block` → `direct`
