DocScan — встановлення на Windows 10/11 (x64)
=============================================

DocScan стежить за новими файлами, перевіряє документи (макроси, DDE, віддалені шаблони, вкладені об'єкти…)
і vendor-правилами, лікує заражені документи, зберігає код макросів і пише результат для агента Wazuh.
Документи з критичною інформацією (правила critical\ пакета правил) ставить у чергу E5Search.

1. З релізу GitHub (PowerShell від адміністратора)
--------------------------------------------------
     [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12   # GitHub - лише TLS 1.2
     $f = "$env:TEMP\DocScan-Install.ps1"
     irm https://github.com/rifatismailov/yara-docscan/releases/latest/download/DocScan-Install.ps1 -OutFile $f
     powershell -ExecutionPolicy Bypass -File $f                          # звичайний ПК (детект + лікування)
     powershell -ExecutionPolicy Bypass -File $f -DetectOnly              # пілот: лише детект і алерти
   Ті самі команди й оновлюють: береться останній реліз (конкретний - -Version 20261116-7b6f6764).
   Успіх - рядок "Done." у кінці.

   У релізі GitHub (vX.Y.Z, напр. v1.0.0) - програма, файлових серверів немає:
     DocScan-windows-x64.zip + .sha256   пакет: bin\ (yara64.exe, yarac64.exe, рантайм VC++), watcher\, updater\,
                                         manager\, install.ps1, uninstall.ps1, README.txt, SHA256SUMS.txt, VERSION.txt
     DocScan-Install.ps1                 качає пакет, звіряє SHA256, запускає install.ps1 з пакета
   Правил у пакеті програми НЕМАЄ: вони завантажуються ОКРЕМО, з джерела правил - за замовчуванням редакція full
   github.com/rifatismailov/Anthophila_Pollen (Anthophila_Hive: виявлення + критичні правила, підпис ключем Hive).
   Інсталятор (через docscan-updater) завантажує їх у пам'ять і пише на диск одразу зашифрованими - відкритих правил
   на ПК немає ні на мить. Інше джерело - -UpdateConfig (rules.mirror.url) або свій пакет -Rules. Далі правила
   оновлює служба DocScanUpdater з того самого джерела (оновлення програми правил не чіпає).
   Правила критичної інформації (третій прохід, черга E5Search) - у тому самому пакеті правил DocScan-rules.zip,
   тека critical\ (скільки завгодно .yar): ставляться й оновлюються разом з правилами на ВСІХ ПК; -NoCritical
   вимикає третій прохід на ПК. Як писати й випускати - docscan-project/DOCSCAN.md, розділ «Третій прохід».
   ПК потрібен доступ до github.com і objects.githubusercontent.com (TLS 1.2).
   Винятки організації (файли, які DocScan не перевіряє): -Whitelist <файл | UNC | URL> (приватний URL - -ListsToken
   або DOCSCAN_LISTS_TOKEN), -NoWhitelist; щоденно з дзеркала - -ListsUrl + -ListsKey. Див. нижче. Чорного списку з
   v1.0.11 немає: -Blacklist / -NoBlacklist приймаються й ігноруються, старий blacklist.json видаляється.
   Інші параметри DocScan-Install.ps1: -NoCritical (вимкнути третій прохід), -MacroUpload <url> (копії коду
   макросів на колектор; без нього код лишається на ПК), -WatchPath, -QuarantineGeneral.
   Нова версія: cirun --release (після зеленого прогону; номер +1: v1.0.1, --bump minor -> v1.1.0).
   Конкретна версія на ПК: DocScan-Install.ps1 -Version v1.0.0.

2. Вручну з розпакованого пакета
--------------------------------
     cd C:\Temp\DocScan
     powershell -ExecutionPolicy Bypass -File .\install.ps1
   Параметри install.ps1:
     -WatchPath 'C:\Users','D:\Shares'   теки для спостереження (за замовчуванням C:\Users)
     -DetectOnly                         пілот: файли НЕ змінюються й не переносяться в карантин
                                         (увімкнути лікування — запустити install.ps1 ще раз без -DetectOnly)
     -MacroUpload http://<сервер>:8080   копії коду макросів на сервер (POST)
     -NoCritical                         вимкнути третій прохід на цьому ПК (критичні правила - у пакеті правил,
                                         rules\critical\; без цього ключа третій прохід працює на всіх ПК)
     -Whitelist <файл.json>              винятки організації -> C:\ProgramData\DocScan\lists\ (див. нижче)
     -NoWhitelist                        прибрати винятки організації
     -ListsUrl <https://...|\\сервер\шара>  дзеркало організації з підписаними винятками (щодня); -ListsToken - для закритого;
                                         -ListsKey ed25519:...
                                         - її публічний ключ; -ListsEveryHours 24
     -NoAvExclusion                      застарілий, ігнорується (винятки антивірусу більше не додаються)
     -Workers 8                          фіксована кількість паралельних сканів (за замовчуванням — автоматично
                                         від 2 до кількості CPU, за чергою і навантаженням CPU)
     -WatcherEngine ps                   старий PowerShell-watcher (один скан за раз) замість docscan-watcher.exe
     -Rules <DocScan-rules-bundle.zip | URL>  свій пакет правил замість джерела правил (за замовчуванням не потрібен:
                                         новий ПК бере правила з Anthophila_Pollen full сам; підпис і кожен файл
                                         перевіряються, на диск — лише зашифровані).
                                         Оновлення вже встановленого ПК — без -Rules: правила лишаються, їх оновлює DocScanUpdater
     -UpdateMode github|mirror|marker|off  автооновлення (служба DocScan Updater), за замовчуванням github
     -UpdateMirror <https://...|\\сервер\шара>   mode mirror: тека з файлами релізу (manifest.json, manifest.sig, пакет)
     -UpdateMarker <файл>                mode marker: файл, який пише агент (за замовчуванням ...\update\update.json)
     -UpdateEveryHours 6                 github / mirror: як часто перевіряти
     -UpdateWindow 22:00-06:00           ставити оновлення лише в цей час
     -UpdateConfig <updater.json|URL>    увесь конфіг оновлень організації одним файлом (дзеркало, ключі, списки);
                                         перевіряється (docscan-updater -CheckConfig) ДО будь-яких змін на ПК;
                                         -Update* / -Lists* поруч змінюють його. Приклад файлу:
                                           { "mode": "mirror",
                                             "mirror": { "url": "https://<дзеркало>/docscan" },
                                             "rules":  { "mirror": { "url": "https://<дзеркало>/rules" } },
                                             "extra_public_keys": [ "ed25519:<ключ організації для правил>" ],
                                             "lists":  { "url": "https://<дзеркало>/lists",
                                                         "public_keys": [ "ed25519:<ключ списків>" ] } }
                                         Разом з -Rules: пакет правил, підписаний ключем з extra_public_keys цього файлу
                                         (правила організації, напр. редакція Anthophila_Hive), теж приймається.

   Винятки (C:\ProgramData\DocScan\lists\whitelist.json - організації, whitelist.local.json - цього ПК, веб).
   Організація веде свої сама. Watcher звіряє з ними кожен новий файл ДО сканування:
     1) виняток збігся -> файл НЕ сканується (INFO "Виняток організації" / "Виняток цього ПК")
     2) інакше         -> звичайна перевірка yara64 (політика, правила YARA, лікування)
   Формат (JSON, UTF-8; у JSON кожен \ подвоюється):
       whitelist.json
       {
         "schema": 1,
         "description": "Програми організації",
         "entries": [
           {"path": "C:\\Users\\*\\Desktop\\App*.lnk", "lnk_target": "\\\\fileserver\\BIN\\",
            "comment": "бухгалтерська програма з файлового сервера", "added": "2026-11-21", "by": "admin"},
           {"sha256": "<64 hex>", "comment": "наша внутрішня програма"}
         ]
       }
   Поля запису - хоча б одне; якщо кілька, файл має збігтися з УСІМА:
     path        де лежить файл: повний шлях з маскою; * - будь-що в межах однієї теки, ** - будь-яка глибина,
                 ? - один символ. Регістр не важливий. Змінних (%USERPROFILE%) немає - лише маски.
     lnk_target  куди веде ярлик (.lnk): мережева тека \\сервер\шара\ (не весь сервер).
                 Ціль ярлика знає модуль docscan: ярлик спершу сканується без лікування, ціль береться зі звіту.
     sha256      вміст файлу (Get-FileHash <файл>): саме цей файл, хоч як його перейменуй; нова версія = новий хеш.
     comment / added / by - для людей (навіщо, коли, хто).
   Для ярлика на свою шару краще path + lnk_target разом: лише маска пропустить і чужий ярлик з такою назвою. Не
   можна дозволити «всі файли теки» (*.*) чи цілий сервер.
   Неправильний файл: install.ps1 його не ставить; зіпсований уже на ПК - watcher лишає попередню справну версію і
   пише ERROR у watcher.log; перечитує файл, щойно він змінився (перезапуск не потрібен). Перевірити заздалегідь:
       docscan-updater.exe -CheckList <файл>
   Ставити: DocScan-Install.ps1 -Whitelist <файл> (попередня версія - <файл>.prev). Оновлення програми й правил
   винятки не чіпає; у публічні релізи вони не потрапляють.

   Винятки з дзеркала організації (необов'язково; інакше - вручну). Служба DocScanUpdater раз на добу бере
   whitelist.json разом з whitelist.json.sig з -ListsUrl і ставить лише список, що підписаний ключем організації і
   має "serial" більший за встановлений (старий підписаний список повторно не підсунути). Інакше лишається поточний,
   у docscan-updates.json - "error" (component "lists") -> Wazuh. Попередня версія - <файл>.prev.
     один раз:   docscan-updater.exe -NewListKey -Out org-lists.key   (секрет - у сейф; виведений ed25519:... - на ПК)
     щоразу:     docscan-updater.exe -SignList whitelist.json -Key org-lists.key
                 (новий serial + whitelist.json.sig; обидва файли - на дзеркало)
     на ПК:      DocScan-Install.ps1 ... -ListsUrl https://lists.org.local/docscan/ -ListsKey ed25519:...
                 закрите дзеркало (Forgejo з входом, приватний репозиторій) - ще -ListsToken <токен лише для читання>
                 (у updater.json - lists.token; DocScanUpdater шле "Authorization: token ..."). Для Forgejo / Gitea
                 адреса теки - .../<власник>/<репозиторій>/raw/branch/main
   Ключ списків окремий від ключа релізів DocScan. Служба DocScanUpdater працює і з -UpdateMode off, якщо є -ListsUrl.
   Параметри встановлення запам'ятовуються (C:\ProgramData\DocScan\install.json): автооновлення зберігає режим ПК.

   Автооновлення (служба "DocScan Updater", DocScanUpdater): ставить лише релізи, підписані CI DocScan, і лише
   новішу версію; якщо нова версія не запустилась — сама повертає попередню. Як оновлюватися — у
   C:\ProgramData\DocScan\update\updater.json (можна правити, потім Restart-Service DocScanUpdater):
     github   раз на 6 год перевіряє останній реліз на GitHub;
     mirror   те саме з вашого сервера / шари (копія файлів релізу);
     marker   чекає, поки агент (Wazuh чи інший) запише update.json, напр.
              {"version": "v1.0.5", "source": "github", "request_id": "job-42"}  (усі поля необов'язкові);
     off      не оновлювати.
   Результати — C:\ProgramData\DocScan\results\docscan-updates.json (подія "Update" для Wazuh), журнал — updater.log.

3. Антивірус
------------
   Винятки антивірусу НЕ потрібні. Правила (rules\*.yar, rules.yarc), карантин (*.docscan-bak) і сховище
   макросів / звітів про об'єкти DocScan зберігає зашифрованими (AES-256-GCM, ключ вшитий у DocScan) —
   антивірус не бачить у його теках ні сигнатур, ні шкідливого вмісту; розшифровує лише DocScan, у пам'яті.
   Оновлення зі старої версії: install.ps1 шифрує старі відкриті файли (docscan-updater -EncryptOld) і лише
   потім прибирає винятки Microsoft Defender, які додавала стара версія. Винятки, задані політикою (GPO/Intune,
   ESET PROTECT), — справа організації, їх можна прибрати там.

4. Wazuh
--------
   Агент: install.ps1 додає в ossec.conf <localfile> (json) на results\docscan-results.json і перезапускає
   WazuhSvc (при помилці конфігурації — відкат). Стара реалізація (active-response doc-scan / yara-scan)
   прибирається повністю, старий карантин переноситься в C:\ProgramData\DocScan\quarantine\legacy.
   На МЕНЕДЖЕРІ (root), один раз:
     1) sh manager/cleanup_manager.sh          — прибирає <command>/<active-response> doc-scan/yara-scan
     2) блок manager/local_rules.docscan.xml → /var/ossec/etc/rules/local_rules.xml
     3) /var/ossec/bin/wazuh-analysisd -t && systemctl restart wazuh-manager
   Подробиці — docscan-project/DOCSCAN.md, розділ «Wazuh».

5. Після встановлення
---------------------
   програма:    C:\Program Files\DocScan  (bin\yara64.exe, rules\ — з rules\critical\*.yar для третього проходу, watcher\)
   результати:  C:\ProgramData\DocScan\results\docscan-results.json   (JSON, рядок на файл — для Wazuh)
                C:\ProgramData\DocScan\results\watcher.log          (лог для людини)
   карантин:    C:\ProgramData\DocScan\quarantine                   (оригінали вилікуваних / видалених файлів)
   макроси:     C:\ProgramData\DocScan\macros                       (код VBA документів, 90 днів / 500 МБ)
   черга:       C:\ProgramData\DocScan\critical\critical.json       (лише третій прохід; забирає інший watcher)
   Усе в C:\ProgramData\DocScan доступне лише SYSTEM і адміністраторам.
   Служба Windows "DocScan Watcher" (DocScanWatcher): стартує з Windows від SYSTEM; після збою Windows сама
   перезапускає її (через 10 с / 10 с / 60 с); зупинка й збої видно в журналі System (події 7036, 7031).
   Лікування (якщо не -DetectOnly): документи з HIGH-вектором лікуються за політикою (rules\docscan-policy.yar);
   LNK, небезпечні PDF, старі .doc/.xls з макросами, RTF з вкладеним об'єктом — у карантин.
   Файл, відкритий у Word, лікується, щойно його закриють (повтор переживає перезавантаження).
   Веб-інтерфейс "DocScan Web" (DocScanWeb): https://docscan.localhost/ — лише з цього ПК; запасна адреса
     https://127.0.0.1:8741/ (-WebPort інший порт, -NoWeb без вебу). Порт 443 (адреса без номера порту) — якщо вільний
     і немає IIS; інакше https://docscan.localhost:8741/ (-NoWeb443 — ніколи не брати 443). Сторінки: стан, виявлення (фільтри за рівнем, датою, шляхом, правилом), журнали, дії у веб.
     HTTPS: сертифікат створюється під час встановлення в сховищі сертифікатів комп'ютера (certlm.msc ->
     Особисті, "DocScan Web 127.0.0.1"), ключ — без права експорту (файлом не лежить); сертифікат стає довіреним у
     Windows (лише docscan.localhost / localhost / 127.0.0.1, не CA; uninstall.ps1 прибирає і ключ).
     Вхід: лише адміністратор цього ПК і лише з його сеансу Windows — браузер працює під обліковим записом із групи
     "Адміністратори", і в форму вводять саме цей обліковий запис (user, ПК\user або пошта Microsoft) і його пароль
     Windows; пароль перевіряє Windows, DocScan паролів не зберігає. Сеанс звичайного користувача, пароль іншого
     облікового запису, cookie сесії з іншого сеансу Windows — відмова. Домен не потрібен.
     Небезпечні дії (режим, знімні носії, винятки, повернення / видалення з карантину, оновлення, скан із
     видаленням) — пароль Windows ще раз, навіть у відкритій сесії: програма, що працює під тим самим користувачем,
     без пароля нічого не змінить.
     Аудит (event "Admin" у docscan-results.json -> Wazuh): кожна дія у вебі з обліковим записом Windows, хто її
     зробив; невдалий вхід (login-failed), невдале підтвердження (confirm-failed), блокування входу після кількох
     невдалих спроб, вхід не з сеансу адміністратора (login-refused), сесія з чужого сеансу (session-refused); у записі — і обліковий запис Windows (admin.windows_user), з якого відкрито веб.
     Оновлення зі старої версії: власний пароль admin (auth.json, initial-password.txt) і ключ файлом (key.pem)
     видаляються, вхід — обліковим записом Windows.
     Налаштування з вебу: «Оновлення» (updater.json; перевіряє docscan-updater -CheckConfig, копія — updater.json.bak;
     служба перечитує файл сама; «Перевірити зараз»), «Режим» (повний / detect only — одразу, без перезапуску;
     теки під наглядом і кількість сканувань у вебі не змінюються — їх задає інсталятор: -WatchPath, -Workers).
     «Винятки» — файли, які DocScan не перевіряє: записи організації з дзеркала (лише перегляд) і записи цього ПК
     (lists\whitelist.local.json; діють разом із записами з дзеркала і ними не перезаписуються).
     Режим — у C:\ProgramData\DocScan\settings.json (watcher читає його поверх параметрів служби; install.ps1
     пише туди свій режим). Свою програму, яку DocScan забрав, — на записі виявлення «Дозволити і повернути файл»
     (запис шлях + sha256 у винятки, файл повертається з карантину).
     Запис виявлення показує, що знайдено в документі: знахідки з поясненням, рівнем, дією й MITRE; докази (віддалений
     шаблон, DDE-команда, підозрілі місця VBA, ціль ярлика, документи в архіві); правила YARA з описом і місцем
     спрацювання. «Об'єкти»: активний вміст кожного документа зі сховища C:\ProgramData\DocScan\macros — код VBA,
     JavaScript і запуск програм у PDF, ярлики, DDE-поля, формули Excel 4.0, зовнішні посилання, вбудовані файли й ActiveX —
     з підсвіченими підозрілими рядками (автозапуск, Shell / PowerShell, мережа, файли, обфускація, WinAPI).
     «Карантин»: усі файли карантину зі звідки / чому; повернути (спершу виключення; знешкоджений документ замінюється
     оригіналом лише з підтвердженням) або видалити назавжди. Політики (docscan-policy.yar) у вебі немає: її
     створюють централізовано, на ПК вона приходить з пакетом правил через дзеркало організації.
     «Сканування»: скан документів на вибраних локальних дисках (без системних і програмних тек); флешка або
     не системний диск (D:) — повністю; теки й файли — у таблиці «Диски» посилання «теки →»:
     позначте галочками (нічого не позначено — скан усієї відкритої теки);
     дія — лише повідомити / лікувати (карантин) / видалити загрози без копії (з підтвердженням); хід, зупинка, історія. Повного скану всіх файлів і скану цілого локального диска немає навмисно:
     знешкодження чи карантин файлів встановлених програм ламає ці програми. У Windows, Program Files,
     ProgramData\Microsoft, AppData\Local\Programs будь-який скан лише повідомляє.
     Знімні носії (флешка, USB-диск, SD): щойно вставили — DocScan сам перевіряє весь носій (usb_scan у settings.json:
     як режим / повний / лише повідомлення / не сканувати); захищений від запису — лише повідомлення.
     Уже перевірені цими правилами файли вдруге не скануються (C:\ProgramData\DocScan\scan\cache.json). У Wazuh —
     лише загрози (HIGH / MEDIUM, події DocsScan / PathScan / USBScan).
     Кожна дія у веб (вхід, невдалий вхід, зміна пароля, налаштування, пауза, скан) — запис event "Admin" у
     docscan-results.json -> Wazuh.

6. Перевірка й обслуговування
-----------------------------
   Get-Service DocScanWatcher, DocScanUpdater    (або services.msc -> "DocScan Watcher", "DocScan Updater")
   Get-Content "C:\Program Files\DocScan\VERSION.txt" -TotalCount 1
   Get-Content C:\ProgramData\DocScan\results\watcher.log -Encoding UTF8 -Wait
   Режим: Get-Content C:\ProgramData\DocScan\results\watcher.log -Encoding UTF8 | Select-String "start:|critical:" | Select -Last 2
     (disarm=True — лікування, disarm=False — лише детект; "critical: off" — третій прохід вимкнений)

   Команди DocScan у PATH (інсталятор додає теки watcher, web, updater; працюють у НОВІЙ консолі, від адміністратора):
     docscan-updater -Once             перевірити оновлення зараз
     docscan-watcher -ScanStatus       що сканується зараз
   Скан з PowerShell (від адміністратора; сканує служба, тут лише запит):
     docscan-watcher -ScanPath E:\ -Wait      (тека, файл або знімний диск)
     ... -ScanDocs [-ScanDetect]     документи на всіх локальних дисках (-ScanDetect — лише повідомлення)
     ... -ScanDelete                 разом з -ScanPath / -ScanDocs: HIGH-файли видалити без копії
     ... -ScanStatus                 що сканується і останні скани;   ... -ScanCancel all   зупинити

   Портативний DocScan (флешка, на ПК нічого не встановлюється, результати - на флешці):
     .\make-portable.ps1 -Target E:\DocScan -Rules <DocScan-rules-bundle.zip або URL>     (з цього пакета)
     E:\DocScan\docscan.exe -ScanDocs -Detect        документи на всіх локальних дисках, лише виявлення
     E:\DocScan\docscan.exe -ScanDocs -Disarm        виявлення + знешкодження (оригінали - у quarantine\ на флешці)
     E:\DocScan\docscan.exe -ScanPath <тека> -Detect
     Звіт: E:\DocScan\results\<ПК>_<дата-час>\report.txt   (докладно - DOCSCAN.md, розділ «Портативний DocScan»)

   Політика (docscan-policy.yar) приходить з пакетом правил через дзеркало організації - змінюйте її там.
     Ручна правка C:\Program Files\DocScan\rules\docscan-policy.yar (+ Restart-Service DocScanWatcher) - лише для
     перевірки: наступне оновлення правил замінить усю теку rules\ (стара лишиться в rules.prev\)
   Видалення: powershell -ExecutionPolicy Bypass -File "C:\Program Files\DocScan\uninstall.ps1" [-Purge]

Вимоги: Windows 10/11 x64, PowerShell 5.1 (є в системі), права адміністратора. Вивід усіх скриптів —
англійською (ASCII), тож кодування консолі й irm не заважають. Повна документація: docscan-project/DOCSCAN.md.
