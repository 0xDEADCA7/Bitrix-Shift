## Windows x64

[Скачать Bitrix Shift для Windows](https://github.com/0xDEADCA7/Bitrix-Shift/releases/download/{tag}/Bitrix-Shift-{tag}-Windows-x64.zip)

Распакуйте ZIP и запустите **`Bitrix.exe`**. Установка не требуется. Исполняемый файл не подписан цифровой подписью.

### Что нового

- «Исключение брандмауэра» в настройках. Телефон открывает раздачу в своей сети, а P2P не упирается в брандмауэр Windows. По умолчанию Windows пропускает подключения к Bitrix, только пока вы отправляете или получаете файлы. Права администратора нужны один раз.

[Руководство](https://github.com/0xDEADCA7/Bitrix-Shift/blob/{tag}/docs/guide.ru.md) · [Приватность](https://github.com/0xDEADCA7/Bitrix-Shift/blob/{tag}/SECURITY.md) · [Лицензия GPLv3](https://github.com/0xDEADCA7/Bitrix-Shift/blob/{tag}/LICENSE)

### Проверка загрузки

Архив собран на GitHub из кода этого тега. `SHA256SUMS.txt` содержит контрольные суммы ZIP и распакованного EXE. Для проверки архива выполните в PowerShell

```powershell
Get-FileHash .\Bitrix-Shift-{tag}-Windows-x64.zip -Algorithm SHA256
```
