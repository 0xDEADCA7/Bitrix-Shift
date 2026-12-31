# Руководство разработчика

## Сборка на Windows

Для первой сборки нужны Rust 2024, Cargo, компоновщик, инструменты C/C++ и CMake. В проверенной среде использовался target `x86_64-pc-windows-gnu`. Оставьте достаточно места под нативные зависимости, особенно при одновременной сборке debug и release.

```powershell
$env:CARGO_TARGET_DIR = "$env:TEMP\btx-target"
$env:BITRIX_DATA = "$env:TEMP\btx-dev"
cargo build --release --locked --bin bitrix
cargo run --release --locked --example cli -- nat
```

Команда `nat` выполняет сетевую диагностику. Для обычной компиляции запускать её не требуется. Готовая программа лежит в `$env:CARGO_TARGET_DIR\release\bitrix.exe`. Бинарные файлы в Git не добавляются.

## Что проверять

| Изменение | Проверка |
| --- | --- |
| Переводы | `cargo test --locked --lib i18n` |
| Экраны и выбор языка | `cargo test --locked --bin bitrix language_switch` |
| Обработка повреждённых файлов | `cargo test --locked --lib broken_files_never_panic` |
| Сеансы передачи и остановка | `cargo test --release --locked --test transfer --test control` |
| Весь стандартный набор | `cargo test --release --locked --no-fail-fast` |
| Виджеты и примеры | `cargo test --locked --manifest-path crates/bitrix-ui/Cargo.toml` |
| Контроллер Quinn | `cargo test --locked --manifest-path crates/bitrix-pace/Cargo.toml` |

Тесты с реальной DHT, Tor и внешними узлами помечены `#[ignore]`. Сначала прочитайте конкретный тест, затем запускайте его отдельно. В той же группе есть длительные измерения. Для сравнения скорости используйте release без параллельной тяжёлой сборки. Время операций с паролями и загрузками в debug может выйти за пределы тайм-аутов.

## Снимки экранов

```powershell
$env:BITRIX_DATA = "$env:TEMP\btx-test"
$env:BITRIX_SHOTS = "$env:TEMP\btx-shots"
cargo test --release --locked --bin bitrix language_switch
Remove-Item Env:BITRIX_SHOTS
```

[Тестовый стенд](src/uitest.rs) рендерит окно через egui_kittest и wgpu при масштабе 2×. Он открывает список языков, выбирает English стрелкой и Enter, переключает остальные языки мышью, проверяет подписи и HTML. Файлы `*-send.png`, `*-receive.png`, `*-settings.png` и `language-menu.png` можно воспроизвести без камеры. Перед заменой снимков проверьте отсутствие действующих QR-кодов, адресов, имён контактов и токенов.

## Локализация

Каталог [messages.txt](locales/messages.txt) хранится в UTF-8. Каждая строка имеет пять полей в порядке `ru|en|de|pl|uk`. Первое поле служит ключом. Не меняйте ключ без синхронного обновления вызывающего кода. Сохраняйте подстановки `{}`. Для подписи вызывайте `t("Получить")`. Не передавайте переводчику имена файлов или произвольный пользовательский ввод.

При добавлении языка обновите `Language`, `LANGUAGES`, код, название, число столбцов, правила множественного числа и единицы в [i18n.rs](src/i18n.rs) и [lib.rs](src/lib.rs). Проверьте конфигурации без поля языка и сохранение нового значения. Затем проверьте все экраны на обрезку текста.

## Git и библиотеки

Для просмотра веток и слияний используйте `git log --graph --oneline --decorate --all`.

Начните изменение в ветке от `main`, например `git switch -c feature/transfer-summary`. Зафиксируйте поведение и тесты вместе. После проверки объедините ветку с `main` через `git merge --no-ff feature/transfer-summary`. В каждом репозитории задайте собственные локальные `user.name` и `user.email` для будущих коммитов.

Для изменения библиотеки работайте в соседнем самостоятельном репозитории. После слияния в его `main` обновите приложение из чистого рабочего дерева. Пример для каталогов на одном уровне:

```powershell
git subtree pull --prefix=crates/bitrix-ui ../bitrix-ui main -m "Update bitrix-ui"
git subtree pull --prefix=crates/bitrix-pace ../bitrix-pace main -m "Update bitrix-pace"
cargo test --release --locked
```

Если зависимости изменились, проверьте изменения `Cargo.lock` в корне приложения. Отдельные lock-файлы библиотек используются только при самостоятельной сборке. При публикации замените относительные пути в командах Git адресами собственных репозиториев. Сборка приложения не требует доступа к ним.

## Выпуск версии

Готовый архив собирает [GitHub Actions](.github/workflows/release.yml), а не чей-то компьютер. Поднимите `version` в `Cargo.toml` и `Cargo.lock`, опишите изменения в [release-notes.md](.github/release-notes.md), слейте их в `main` и отправьте тег:

```powershell
git tag -a v0.1.2 -m "Bitrix Shift v0.1.2"
git push origin v0.1.2
```

Релиз появится сам, когда архив пройдёт проверку. После этого обновите ссылки на скачивание в README. Чтобы проверить сборку без публикации, запустите **Release** вручную на вкладке Actions.
