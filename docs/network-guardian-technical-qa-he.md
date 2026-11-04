# Network Guardian Technical Q&A

# Project Overview

## מה הפרויקט עושה

`Network Guardian` הוא כלי Python לניטור רשת מקומית, גילוי מכשירים, ניתוח התנהגות רשת, העשרת חולשות, ותגובה מבוקרת דרך agent-ים. הוא בנוי גם כאפליקציה עצמאית וגם כ־Core Skill עבור OpenClaw, כך ש־AI agent יכול לקבל תמונת מצב, להבין סיכונים, להציע פעולות ולבצע אותן רק לאחר אישור.

## מטרת הסייבר

המטרה היא לספק יכולת דמוית `NDR` מקומי ו־`Security Orchestration`:

- לזהות מי מחובר לרשת.
- לזהות התנהגות חשודה: ARP/NDP spoofing, Wi-Fi deauth flood, DNS anomalies, beaconing, bandwidth spikes.
- להעשיר חשיפות מול `NVD/CVE`.
- לבדוק endpoint דרך agent מאומת.
- להפריד בין ניטור לא פולשני לבין פעולות משנות מצב כמו scan/remediation.

הפרויקט לא מתיימר להיות `EDR`, `SIEM`, או אנטי־וירוס מלא.

## רכיבים מרכזיים

| רכיב | אחריות |
|---|---|
| `PacketSniffer` | לכידת packet metadata עם Scapy ללא שמירת payload מלא. |
| `PacketProcessor` | זיהוי ARP/NDP spoofing ו־Wi-Fi deauth flood. |
| `DeviceTracker` | בניית זהות מכשיר לפי IP/MAC/hostname ושמירת היסטוריית התנהגות. |
| `BehaviorAnalyzer` | זיהוי beaconing, DNS entropy, DNS failures, bandwidth/connection anomalies. |
| `FlowSecurityMonitor` | ניתוח flows, זיהוי שירותים, threat intel, CVE lookup וכתיבת snapshot לדשבורד. |
| `UnifiedInventoryRecord` | איחוד router inventory, active discovery ו־passive observations. |
| `ActionManager` | ניהול router drivers, endpoint jobs, approval workflow וביצוע פעולות. |
| `EndpointActionDriver` | שליחת jobs ל־endpoint agent דרך HTTP עם Bearer/JWT token. |
| `AgentExecutor` | ביצוע פעולות מקומיות מוגבלות: scan, collect processes, collect connections, quarantine/delete. |
| `OpenClawAdapter` | חוזה יציב בין OpenClaw לבין המערכת. |
| `OpenClawOperator` | event loop, המלצות, cooldowns, hourly discovery ו־pending approvals. |
| `AlertManager` / `EndpointJobStore` | שמירת alerts ו־jobs באמצעות SQLModel/SQLite. |

# Hard Cybersecurity Questions and Answers

## 1. מהו threat model ריאלי של הפרויקט?

הפרויקט מתאים לרשת ביתית/משרדית קטנה שבה רוצים לזהות מכשירים, חשיפות ושינויים חשודים. הוא מכסה בעיקר:

- מכשיר חדש שהתחבר לרשת.
- ARP/NDP spoofing ברמת LAN.
- Wi-Fi deauthentication flood, בתנאי שיש גישה למסגרות Wi-Fi מתאימות.
- תקשורת ל־IP זדוני ידוע לפי threat intelligence.
- beaconing או DNS anomalies שעלולים להצביע על malware/C2.
- endpoint triage בסיסי דרך agent.

הוא לא מכסה באופן מלא:

- תוקף שמסתתר בתוך TLS ללא metadata חשוד.
- תוקף שלא מייצר traffic שנראה לנקודת הניטור.
- מתקפות cloud/account takeover.
- memory malware מתקדם.
- rootkit שמסתיר תהליכים מה־OS.
- זיהוי malware ברמת commercial EDR.

הנחת העבודה היא שהמערכת היא sensor מקומי, לא מקור אמת מוחלט.

## 2. למה router inventory מקבל עדיפות על passive sniffing?

Passive sniffing רואה רק traffic שעובר דרך הממשק שמאזין. ברשת switched רגילה הוא עלול לפספס מכשירים שקטים או traffic שאינו משודר. Router inventory, DHCP leases ו־ARP table של הנתב יודעים טוב יותר מי מחובר כרגע.

לכן המימוש בוחר היררכיית אמון:

1. router client list.
2. DHCP/ARP מהנתב.
3. active ARP/NDP scan.
4. passive packet observations.

הסיכון הוא שאם הנתב לא נתמך, לא מחזיר נתונים, או נפרץ — האמון הזה נפגע. לכן הפרויקט משלב מקורות ולא מסתמך רק על מקור אחד.

## 3. האם ARP spoofing detection אמין?

המימוש מזהה שינוי מהיר של MAC עבור אותו IP בתוך חלון זמן. זה טוב לזיהוי MITM קלאסי שבו תוקף מכריז “אני ה־gateway” או “אני ה־victim”.

יתרונות:

- פשוט, מהיר, O(1) לכל packet.
- לא דורש מודל ML.
- מתאים לרשתות קטנות.

מגבלות:

- DHCP renewal אמיתי או MAC randomization יכולים ליצור false positive.
- תוקף איטי שמחכה מעבר לחלון הזמן עלול לחמוק.
- אם המערכת לא ראתה את ה־MAC המקורי, קשה לקבוע מה “נכון”.
- היא לא מוכיחה כוונה זדונית; היא מזהה conflict.

לכן נכון להציג alert כזה כ־“suspicious ARP claim conflict”, לא כהוכחת תקיפה מוחלטת.

## 4. מה מגבלות Wi-Fi deauth flood detection?

הקוד מזהה כמות חריגה של `Dot11Deauth` frames בחלון זמן. יש זיהוי גלובלי וזיהוי לפי source MAC.

זה חזק נגד flood גלוי, אבל מוגבל:

- נדרש adapter/driver שתומך ב־monitor mode.
- בלי monitor mode, רוב תחנות הקצה לא יראו management frames.
- source MAC ניתן לזיוף, לכן זיהוי לפי MAC אינו אמין תמיד.
- global threshold מזהה flood גם אם ה־MAC משתנה, אבל לא מזהה מי התוקף.
- deauth לגיטימי בזמן roaming או בעיות AP יכול ליצור false positives.

לכן המסקנה הנכונה היא “deauth flood observed”, לא “המכשיר X הוא בוודאות התוקף”.

## 5. האם DNS anomaly detection מספיק לזיהוי malware?

לא. DNS entropy ו־repeated DNS failures הם signals בלבד. High-entropy domains יכולים להצביע על DGA, אבל גם CDNs, tracking, anti-abuse systems או random subdomains לגיטימיים עלולים להיראות דומים.

False negatives אפשריים כאשר:

- המכשיר משתמש ב־DoH/DoT.
- malware משתמש בדומיינים רגילים.
- C2 משתמש בכתובות IP ישירות.
- ה־DNS traffic לא עובר דרך נקודת הניטור.

לכן DNS anomaly צריך להעלות confidence, לא לשמש verdict יחיד.

## 6. איך beaconing מזוהה ומה אפשרות ההתחמקות?

המימוש שומר timestamps לכל destination ובודק אם יש מספיק חיבורים עם interval יציב וסטיית תקן נמוכה. זה מתאים לזיהוי “heartbeat” מחזורי.

Complexity: עבור כל destination נבדקים timestamps בחלון זמן, O(k) ביחס למספר האירועים לאותו יעד.

התחמקות:

- הוספת jitter.
- שינוי destination.
- שימוש ב־CDN.
- הורדת תדירות מתחת לסף.
- tunneling דרך שירותים לגיטימיים.

False positives:

- IoT telemetry.
- cloud sync.
- software update checks.
- messaging apps.

לכן beaconing הוא behavioral indicator, לא הוכחת malware.

## 7. האם threat intelligence lookup אמין?

הפרויקט משתמש ב־feed של malicious IPs וב־cache מקומי. Set membership נותן O(1) lookup, וזה מתאים לניטור בזמן אמת.

אבל threat intelligence מוגבל:

- IP יכול להשתנות בעלות או לשמש CDN/shared hosting.
- feed עלול להיות stale.
- malware חדש לא בהכרח מופיע ב־feed.
- IP ידוע כרע לא תמיד אומר שהחיבור הספציפי רע.

לכן נכון לשלב threat intel עם context: איזה מכשיר, איזה port, כמה פעמים, האם יש beaconing, והאם יש endpoint findings.

## 8. איך הפרויקט מונע מ־AI לבצע remediation מסוכן?

הארכיטקטורה מפרידה בין recommendation לבין execution. `OpenClawAdapter` מאפשר יצירת scan/remediation job, אבל הפעולה נשארת pending עד approval. `ActionManager.execute_job` בודק `approval_status` לפני ביצוע.

זו החלטה חשובה כי AI agent לא צריך להרוג process או למחוק file ללא אישור. עם זאת, endpoint agent עצמו מאפשר destructive jobs לפי policy. במצב production עדיף ש־destructive jobs יהיו disabled כברירת מחדל ויופעלו רק במפורש.

## 9. מה סיכוני האבטחה ב־endpoint agent?

ה־agent מקבל `/jobs/execute` ומבצע פעולות מקומיות. יש אימות Bearer/JWT, אבל קיימים סיכונים:

- אם עובדים ב־HTTP ללא TLS, token יכול להיחשף ברשת.
- token סטטי מסוכן אם הוא משותף בין endpoints.
- destructive jobs כוללים kill process, quarantine file ו־delete file.
- אם allowed file roots לא מוגדרים, ברירת המחדל מתירה כל path.

הקשחה מומלצת:

- HTTPS/mTLS.
- token נפרד לכל endpoint.
- short-lived JWT.
- destructive jobs disabled by default.
- allowed roots חובה.
- audit log לכל job.

## 10. מה הפרויקט לא יכול לראות בגלל הצפנה?

הפרויקט רואה metadata: IPs, ports, DNS אם לא מוצפן, sizes, timing, service hints. הוא לא רואה תוכן HTTPS, payload של TLS, credentials, או commands בתוך session מוצפן.

לכן הוא מתאים לזיהוי pattern, exposure ו־metadata anomalies, אבל לא לזיהוי חתימות payload מוצפנות.

## 11. איך מטפלים ב־false positives?

הפרויקט משתמש בכמה מנגנונים:

- severity/confidence במקום verdict בינארי.
- correlation עם CVE או threat intel להעלאת סיכון.
- cooldowns כדי למנוע alert spam.
- router-priority inventory כדי לצמצם מכשירים מדומים.
- approval-gated actions כדי לא לבצע תגובה אוטומטית על signal חלש.

הגישה הנכונה היא triage: alert מוביל לבדיקה, לא בהכרח לפעולת חסימה.

## 12. מה קורה בעומס traffic גבוה?

`PacketSniffer.stream` משתמש ב־queue בגודל 10000 וזורק metadata אם התור מלא. זו בחירה הגיונית כדי לא להפיל את התהליך, אבל היא יוצרת sampling loss. בנוסף, שמירת packet history ב־DeviceTracker עלולה לגדול בזיכרון אם אין retention.

במערכת production צריך להוסיף:

- ring buffers לפי device.
- aggregation במקום שמירת כל metadata.
- backpressure metrics.
- rate limiting.
- persistent flow summaries.

# Data Structures: Choices, Alternatives, Pros, Cons

הטבלה הבאה מסכמת את הבחירות המרכזיות, ולאחריה יש פירוט מלא לכל מבנה נתונים.
הפירוט מסביר למה המבנה נבחר, אילו חלופות נשקלו, ולמה החלופות פחות מתאימות לפרויקט הזה.
הדגש הוא לא רק על “מה עובד”, אלא על התאמה ל־network monitoring מקומי, explainability, בדיקות ותחזוקה.

| Data Structure | איפה משתמשים | למה נבחר | חלופות | יתרונות | חסרונות |
|---|---|---|---|---|---|
| `dataclass` models | `PacketMetadata`, `DeviceSnapshot`, `Detection`, `EndpointJob` | מודלים פנימיים פשוטים, typed, קלים לבדיקה | dict, Pydantic, SQLModel | קריא, מהיר, מינימום overhead | פחות validation runtime |
| `set` | MACs, IPs, services, source lists, IOCs | מניעת כפילויות ו־O(1) membership | list, tuple | יעיל, טבעי ל־unique values | לא שומר סדר |
| `dict` indexes | `_uid_by_mac`, `_uid_by_ip`, `devices_by_uid` | lookup מהיר לפי זהות | סריקה של list, DB lookup | O(1) average | צריך לשמור consistency |
| `deque` | deauth sliding windows | מחיקה מהירה מהתחלה | list, ring buffer | O(1) amortized append/pop-left | memory תלוי traffic בחלון |
| `list` | packet history, detections, jobs output | סדר חשוב וקל serialization | deque, DB table | פשוט, מתאים לדוחות | עלול לגדול בלי retention |
| `defaultdict` | per-device flows, sources, ports | הפחתת boilerplate | dict רגיל | קוד נקי | עלול ליצור keys בטעות |
| SQLModel tables | alerts, endpoint jobs, results | persistence ושאילתות בסיסיות | JSON files, raw SQLite, PostgreSQL | typed ORM, נוח לפיתוח | SQLite מוגבל ל־scale גבוה |
| JSON cache | NVD cache, threat intel cache, operator state | פשוט, מקומי, portable | Redis, SQLite, memory only | קל לדיבוג | corruption/concurrency פחות טובים |
| Pydantic models | `AgentJobRequest`, `AgentExecutionResult` | validation ב־API boundary | dataclass, manual validation | מגן על API input | overhead קטן |
| bounded queue | packet stream queue | הגנה מזיכרון לא מוגבל | unbounded queue, direct callback | מונע crash בעומס | packet metadata עלול להיזרק |

## פירוט והצדקה לפי מבנה נתונים

### `dataclass` models

`dataclass` נבחר עבור מודלים פנימיים כמו `PacketMetadata`, `DeviceSnapshot`, `Detection`, `EndpointJob` כי אלו אובייקטים שמייצגים state פנימי לאחר שהמידע כבר עבר normalization בסיסי.
החלופה הפשוטה ביותר הייתה להשתמש ב־`dict`, אבל `dict` היה מחליש את הבטיחות: טעות בשם שדה כמו `dst_ip` מול `destination_ip` הייתה מתגלה רק בזמן ריצה, ולעיתים מאוחר מדי.
חלופה אחרת הייתה להשתמש ב־`Pydantic` בכל המערכת, אבל זה מוסיף runtime validation ו־overhead שאינם נדרשים בכל packet או detection פנימי.
`SQLModel` מתאים לשכבת persistence, לא לכל אובייקט זמני בזיכרון, כי ערבוב ORM עם מודל runtime היה מקשה על בדיקות ועל הפרדה בין ניתוח לבין שמירה.
לכן `dataclass` הוא האיזון הנכון: typed, קריא, קל לבדיקה, ועדיין מספיק קל ומהיר עבור pipeline שמטפל בהרבה אירועי רשת.

### `set`

`set` נבחר עבור IPs, MACs, services, source lists ו־IOCs כי בכל המקומות האלה המשמעות המרכזית היא membership וייחודיות, לא סדר.
לדוגמה, למכשיר יכולות להיות כמה כתובות IP וכמה MACs לאורך זמן, אבל אין ערך בכך שאותה כתובת תופיע פעמיים.
חלופה של `list` הייתה פשוטה יותר ל־serialization, אך הייתה דורשת בדיקת כפילויות ידנית ו־membership ב־O(n), דבר שפחות מתאים ל־threat intel lookups.
חלופה של `tuple` הייתה immutable וברורה, אבל לא מתאימה למצב שבו device profile מתעדכן לאורך זמן מתוך packets ו־router inventory.
לכן `set` עדיף כאן כי הוא מייצג במדויק את המודל: קבוצה של מזהים או indicators ללא כפילויות, עם lookup ממוצע של O(1).

### `dict` indexes

`dict` indexes כמו `_uid_by_mac`, `_uid_by_ip` ו־`devices_by_uid` נבחרו כדי לאפשר שיוך מהיר בין observation לבין device profile.
במערכת ניטור, כל packet או flow חייב להתמפות למכשיר בלי לסרוק את כל המכשירים בכל פעם, אחרת runtime היה הופך ל־O(n) לכל אירוע.
חלופה של `list` עם חיפוש לינארי הייתה פשוטה יותר, אבל הייתה מתדרדרת מהר ברשת עם הרבה מכשירים או traffic גבוה.
חלופה של DB lookup לכל packet הייתה נותנת persistence, אבל הייתה איטית מדי ומערבבת שכבת storage בתוך hot path של ניתוח בזמן אמת.
לכן `dict` הוא הבחירה הנכונה: הוא שומר את ה־hot path בזיכרון, O(1) בממוצע, ומשאיר DB רק לשמירת תוצאות חשובות כמו alerts ו־jobs.

### `deque`

`deque` נבחר עבור sliding windows בזיהוי Wi-Fi deauth flood כי צריך להוסיף timestamps בסוף ולהסיר timestamps ישנים מההתחלה.
ב־`list`, מחיקה מההתחלה היא O(n), ולכן חלון שמתעדכן בתדירות גבוהה היה יוצר overhead מיותר.
חלופה של ring buffer ייעודי הייתה יעילה גם כן, אבל הייתה דורשת יותר קוד וקשה יותר להסביר ולבדוק ביחס לצורך הנוכחי.
חלופה של time buckets הייתה יכולה להתאים ל־metrics גסים, אבל פחות מדויקת כאשר צריך לדעת אילו אירועים עדיין בתוך חלון של 60 שניות.
לכן `deque` מתאים מאוד: append ו־popleft הם O(1) amortized, הקוד פשוט, וההתנהגות שקופה לבדיקות.

### `list`

`list` נבחר עבור packet history, detections, job outputs ו־report devices כי במקרים האלה סדר האירועים חשוב וקל לייצר JSON/דוחות.
לדוגמה, detections ו־findings צריכים לעבור הלאה ל־alert manager או לדשבורד בסדר שנוצרו, ולא כקבוצה חסרת סדר.
חלופה של `set` הייתה מונעת כפילויות, אבל הייתה מאבדת סדר ודורשת שהאובייקטים יהיו hashable.
חלופה של DB table לכל packet הייתה נותנת forensic retention, אבל הייתה כבדה מדי לכלי מקומי ועלולה לפגוע בביצועים ובפרטיות.
החיסרון של `list` הוא גדילה בזיכרון, ולכן הבחירה נכונה לשלב הנוכחי אך דורשת בעתיד retention או capped buffers אם המערכת תרוץ לאורך זמן בעומס גבוה.

### `defaultdict`

`defaultdict` נבחר במקומות כמו per-device flows, source sets ו־open ports כדי להפחית boilerplate של בדיקות “האם key קיים”.
במערכת שמאגדת observations ממקורות רבים, הקוד הופך קריא יותר כאשר אפשר לכתוב `self._device_flows[key].append(flow)` בלי initialization ידני.
חלופה של `dict` רגיל הייתה בטוחה יותר מפני יצירת keys בטעות, אבל הייתה מוסיפה הרבה קוד טכני שאינו קשור ללוגיקת הסייבר.
חלופה של מבנה מחלקות מורכב לכל aggregation הייתה משפרת type safety, אך הייתה מכבידה על חלקים שמטרתם בעיקר איסוף פשוט של metadata.
לכן `defaultdict` מתאים, בתנאי שמשתמשים בו רק בשכבות aggregation ולא בגבולות API שבהם צריך validation מפורש.

### SQLModel tables

`SQLModel` נבחר עבור alerts, endpoint jobs ו־job results כי אלו ישויות שצריכות persistence, שאילתות, primary keys ומעקב לאורך זמן.
חלופה של JSON files הייתה פשוטה, אך פחות מתאימה ל־jobs עם statuses, results ועדכונים חוזרים, במיוחד כאשר צריך לעדכן רשומה קיימת.
חלופה של raw SQLite הייתה יעילה אך פחות קריאה, דורשת SQL ידני, ומגדילה סיכון לטעויות schema או serialization.
חלופה של PostgreSQL הייתה חזקה יותר production-scale, אבל לא מוצדקת לכלי מקומי שרץ על מחשב יחיד ודורש התקנה פשוטה.
לכן SQLModel/SQLite נותן איזון טוב: persistence אמיתי, מודלים typed, setup קל, ועדיין אפשרות עתידית לעבור ל־DB חזק יותר דרך connection URL.

### JSON cache

JSON cache נבחר עבור NVD cache, threat intel cache ו־operator state כי המידע צריך להיות מקומי, קריא וקל למחיקה או בדיקה ידנית.
חלופה של memory-only cache הייתה מהירה, אבל כל restart היה מאבד threat intel/NVD/operator state ומגדיל תלות ברשת חיצונית.
חלופה של Redis הייתה טובה ל־scale או multi-process, אבל דורשת שירות נוסף, deployment מורכב יותר ותחזוקה שאינה מוצדקת לפרויקט מקומי.
חלופה של SQLite לכל cache הייתה עקבית יותר מבחינת storage, אך הייתה פחות נוחה לקריאה ידנית ולדיבוג מהיר של feeds ו־state.
לכן JSON מתאים כאן: הוא פשוט, portable, מספיק אמין לשלב הזה, והמידע שנשמר בו אינו transaction-critical כמו job execution state.

### Pydantic models

`Pydantic` נבחר בגבולות API של ה־endpoint agent, למשל `AgentJobRequest` ו־`AgentExecutionResult`, כי שם המידע מגיע מבחוץ ולא ניתן לסמוך עליו.
בנקודת כניסה כמו `/jobs/execute`, validation חייב להיות קשיח: `job_type` חייב להיות string, ו־`parameters` חייב להיות object.
חלופה של `dataclass` הייתה קלה יותר, אבל לא הייתה מספקת validation אוטומטי של payload שמגיע מ־HTTP.
חלופה של manual validation הייתה אפשרית, אך הייתה מפזרת לוגיקת בדיקות בכל endpoint ומגדילה סיכון לפספוס edge cases.
לכן Pydantic נבחר רק בגבול החיצוני שבו הוא מוסיף אבטחה ותחזוקה, ולא בכל hot path פנימי שבו הוא היה מוסיף overhead לא נחוץ.

### Bounded queue

bounded queue נבחר ב־`PacketSniffer.stream` כדי למנוע מצב שבו traffic גבוה גורם לזיכרון לגדול בלי גבול.
בכלי ניטור, עדיף לאבד חלק מה־metadata תחת עומס מאשר להפיל את כל התהליך בגלל memory exhaustion.
חלופה של unbounded queue הייתה שומרת יותר אירועים בטווח קצר, אבל מסוכנת יותר כי attacker יכול לייצר traffic שממלא זיכרון.
חלופה של direct callback הייתה מהירה ופשוטה, אך הייתה מצמידה את קצב ה־sniffing לקצב העיבוד ועלולה לגרום blocking או איבוד שליטה על pipeline.
לכן bounded queue היא בחירה הגנתית: היא מקריבה completeness תחת עומס קיצוני כדי לשמור על זמינות ויציבות המערכת.

# Algorithms: Choices, Alternatives, Pros, Cons

הטבלה הבאה מסכמת את האלגוריתמים המרכזיים, ולאחריה יש הסבר מפורט לכל אחד.
בכל הסבר מופיעים הבעיה שהאלגוריתם פותר, למה הוא נבחר, מה החלופות, ומה המחיר של הבחירה.
בפרויקט אבטחתי חשוב במיוחד להבחין בין detection signal לבין הוכחה חד־משמעית לתקיפה.

## פרמטרים לזמני ריצה בסעיף זה

- `P_pkt` = מספר packets שנקלטו או עובדו במחזור.
- `P_l2` = מספר packets רלוונטיים ל־ARP/NDP/Wi-Fi L2.
- `P_wifi` = מספר Wi-Fi management frames רלוונטיים, בעיקר deauth frames.
- `C_claims` = מספר IP/MAC claims שנשמרים לזיהוי ARP/NDP conflicts.
- `D` = מספר מכשירים מנוטרים.
- `N_obs` = מספר רשומות inventory/observations שמאחדים מ־router/backend/passive sources.
- `Q_dns` = מספר DNS queries שנבדקים.
- `L_domain` = אורך דומיין ממוצע או מקסימלי בזמן חישוב entropy.
- `K_dest` = מספר destinations שונים שנשמרו עבור מכשיר.
- `T_dest` = מספר timestamps שנבדקים בחלון beaconing.
- `I_ioc` = מספר indicators ב־threat-intelligence feed.
- `R_cve` = מספר CVE records שמוחזרים או נקראים מ־cache עבור service.
- `B_banner` = אורך service banner שנקרא מ־socket.
- `Proc` = מספר processes ב־endpoint.
- `Conn` = מספר network connections ב־endpoint.
- `Bytes_hash` = סך bytes שנקראו מקבצי executable לצורך hashing.

| Algorithm / Method | בעיה שהוא פותר | Complexity | חלופות | למה מתאים כאן |
|---|---|---:|---|---|
| Packet metadata extraction | הפיכת packets ל־metadata בטוח לניתוח | O(P_pkt), O(1) לכל packet | full PCAP parsing, Zeek | פחות privacy risk ופחות storage |
| IP/MAC identity tracking | שיוך traffic למכשיר | O(P_pkt) total, O(1) average לכל observation | DB lookup, graph identity | מהיר ומתאים לניטור חי |
| Conservative inventory merge | איחוד router/backend observations | O(N_obs²) worst-case | union-find, hash-index merge | פשוט ומדויק לרשת קטנה |
| ARP/NDP claim conflict | גילוי spoofing בסיסי | O(P_l2), O(1) לכל claim; cleanup תקופתי O(C_claims) | ARP table baseline, switch inspection | עובד בלי ציוד enterprise |
| Deauth sliding window | גילוי Wi-Fi deauth flood | O(P_wifi), O(1) amortized לכל frame | time buckets, IDS signatures | פשוט ויעיל |
| Shannon entropy DNS | זיהוי DGA-like domains | O(Q_dns × L_domain) | ML DGA classifier, blocklists | טוב כ־signal בסיסי |
| Beacon interval stddev | גילוי periodic C2 behavior | O(K_dest + T_dest) לכל מכשיר בחלון | FFT, clustering, ML | explainable וקל להצגה |
| Threshold anomalies | bandwidth/connection spikes | O(D), O(1) לכל מכשיר | baselining per device, EWMA | פשוט, אבל פחות מדויק |
| Threat intel set lookup | זיהוי IP/hash/domain ידוע כרע | load O(I_ioc), lookup O(1) average | external API per event, Bloom filter | מהיר ולא תלוי רשת בזמן אמת |
| NVD caching | העשרת CVE לשירותים | cache hit O(R_cve), cache miss network-bound + O(R_cve) | local CVE DB, commercial scanner | מתאים לפרויקט עצמאי |
| Banner grabbing regex | זיהוי service/version | O(B_banner × regex_count) + network timeout | nmap probes, CPE matching | קל, לא אגרסיבי |
| Endpoint IOC scan | בדיקת processes/connections מול IOCs | O(Proc + Conn + Bytes_hash) | YARA, EDR telemetry | בסיס טוב ל־triage |

## פירוט והצדקה לפי אלגוריתם

### Packet metadata extraction

האלגוריתם מחלץ מכל packet רק metadata חשוב: IPs, ports, protocol, size, MACs ו־DNS query כאשר קיים.
הבחירה הזו נובעת משיקולי פרטיות וביצועים: אין צורך לשמור payload מלא כדי לזהות הרבה דפוסי NDR בסיסיים.
חלופה של full PCAP capture הייתה מספקת יכולת forensic עמוקה יותר, אך הייתה יוצרת סיכון פרטיות, storage גבוה וקושי משפטי/תפעולי.
חלופה של Zeek הייתה חזקה ומקצועית יותר, אבל הייתה מוסיפה dependency חיצוני כבד ומקטינה את העצמאות של פרויקט Python מקומי.
לכן metadata extraction מתאים יותר: O(1) לכל packet, קל לבדיקה, מספק מספיק context לרוב detections בפרויקט, ולא הופך את הכלי למאגר payload רגיש.
במחזור מלא של `P_pkt` packets, העלות היא O(P_pkt), והדרך העיקרית לשפר אותה היא BPF filter צר יותר, לא אלגוריתם אחר.

### IP/MAC identity tracking

האלגוריתם ממפה observations למכשירים באמצעות MAC, IP ו־hostname, ושומר indexes מהירים כדי למצוא או ליצור `DeviceProfile`.
הוא נבחר כי traffic ברשת מגיע כזרם אירועים, וכל אירוע צריך להיות משויך למכשיר במהירות כדי לבנות היסטוריה התנהגותית.
חלופה של זיהוי לפי IP בלבד הייתה פשוטה יותר, אבל נכשלת ב־DHCP reuse, IPv6, multi-homing ו־כתובות שמשתנות.
חלופה של graph identity עשירה הייתה יכולה לייצג קשרים מורכבים יותר, אך הייתה מסבכת את הקוד ואת ההסבר מעבר לצורך של רשת מקומית.
לכן השיטה הנוכחית מאזנת: היא לא ממזגת זהויות באופן אגרסיבי מדי, אבל עדיין נותנת lookup ממוצע O(1) והתנהגות צפויה.
במקרה נדיר של merge בין profiles, יש עלות נוספת של מיזוג ומיון histories, ולכן זה לא O(1) מוחלט בכל תרחיש.

### Conservative inventory merge

האלגוריתם מאחד router clients, backend devices ו־passive observations לתצוגת inventory אחת, תוך עדיפות למקורות חזקים.
הוא נבחר כי passive sniffing לבדו אינו מקור אמת, ומצד שני router data לבדו אינו מסביר התנהגות או סיכונים.
חלופה של merge לפי IP בלבד הייתה גורמת לטעויות כאשר IP עובר בין מכשירים או כאשר יש רשומות weak-only.
חלופה של union-find הייתה משפרת ביצועים ואלגנטיות עבור datasets גדולים, אבל הייתה פחות שקופה וקשה יותר להתאים לכללי “strong source” מול “weak source”.
לכן merge שמרני עדיף כאן: הוא אולי O(N_obs²) worst-case, אבל ברשת ביתית/משרדית N_obs קטן, והדיוק וההסבר חשובים יותר ממיקרו־אופטימיזציה.
אפשר לשפר ל־O(N_obs) באמצעות indexes לפי MAC/IP, אבל זה דורש עבודה בינונית כדי לא לפגוע בכללי strong/weak source וב־guardrails נגד merge שגוי.

### ARP/NDP claim conflict

האלגוריתם מזהה מצב שבו אותו IP נטען על ידי MAC שונה בתוך חלון זמן קצר, ומפיק alert על ARP/NDP spoofing אפשרי.
הוא נבחר כי זו אינדיקציה פשוטה וברורה למתקפות MITM נפוצות ברשת LAN, והיא אינה דורשת ציוד enterprise.
חלופה של baseline ידני של ARP table הייתה יכולה להקטין false positives, אבל דורשת תחזוקה, enrollment ותמיכה בשינויים לגיטימיים.
חלופה של switch/router inspection הייתה מדויקת יותר, אך תלויה בציוד מנוהל וב־APIs שלא זמינים ברוב הרשתות הביתיות.
לכן claim conflict הוא signal טוב: O(1) לכל claim, קל להסביר, אבל צריך להציג אותו כחשד מבוסס ראיות ולא כהוכחה מוחלטת.
ה־cleanup של claims ישנים הוא O(C_claims), אך הוא מתבצע תקופתית ולא על כל packet ולכן אינו צוואר בקבוק רגיל.

### Deauth sliding window

האלגוריתם שומר timestamps של deauthentication frames ומתריע כאשר הכמות בחלון זמן עוברת threshold.
הוא נבחר כי deauth flood הוא pattern כמותי: לא packet בודד מעניין, אלא הצטברות חריגה בזמן קצר.
חלופה של IDS signatures הייתה יכולה להיות עשירה יותר, אבל דורשת rule engine ותחזוקת signatures.
חלופה של time buckets הייתה יעילה למדדים כלליים, אך פחות מדויקת כאשר צריך חלון נע אמיתי של 60 שניות.
לכן sliding window עם `deque` מתאים: O(1) amortized לעדכון, קל לבדיקה, ומספיק טוב לזיהוי flood גלוי, גם אם אינו מזהה תוקף שמזייף MAC.
הסיבה ל־amortized היא שכל timestamp נכנס פעם אחת ויוצא פעם אחת מה־deque לאורך חיי החלון.

### Shannon entropy DNS

האלגוריתם מחשב entropy לדומיינים ומזהה דומיינים שנראים אקראיים או generated.
הוא נבחר כי DGA-like domains נוטים להיות בעלי randomness גבוה, והחישוב פשוט, explainable ומהיר.
חלופה של ML DGA classifier הייתה יכולה להיות מדויקת יותר, אבל דורשת dataset, training, validation ותחזוקה מול concept drift.
חלופה של domain blocklists בלבד הייתה מפספסת דומיינים חדשים שלא הופיעו עדיין ב־feed.
לכן entropy הוא signal בסיסי טוב: O(L) לאורך הדומיין, קל להסביר בבחינה, אבל חייבים לשלב אותו עם signals נוספים כדי לצמצם false positives.
כאשר בודקים `Q_dns` queries, העלות הכוללת היא O(Q_dns × L_domain), ולכן אפשר לשפר עם cache לפי domain אם אותם domains חוזרים הרבה.

### Beacon interval standard deviation

האלגוריתם בודק האם מכשיר יוצר חיבורים מחזוריים לאותו יעד עם interval יציב וסטיית תקן נמוכה.
הוא נבחר כי beaconing של C2 או telemetry אוטומטי מתבטא פעמים רבות בדפוס תזמון, גם כאשר ה־payload מוצפן.
חלופה של FFT או signal processing הייתה יכולה לזהות מחזוריות מורכבת יותר, אך מסובכת להסבר ודורשת יותר נתונים רציפים.
חלופה של clustering/ML הייתה יכולה לזהות דפוסים גמישים יותר, אך הייתה פחות deterministic ופחות מתאימה למסמך הגנה טכני.
לכן stddev על intervals מתאים לפרויקט: O(k) לכל destination בחלון, explainable, ומספיק חזק כ־indicator, אך לא כהוכחת malware בפני עצמו.
בפועל הקוד עובר על destinations ועל timestamps בחלון, ולכן הסימון המדויק יותר הוא O(K_dest + T_dest) לכל מכשיר.

### Threshold anomalies

האלגוריתם מזהה bandwidth spike או connection volume anomaly כאשר ערך עובר סף מוגדר.
הוא נבחר כי thresholds הם פשוטים, צפויים, ניתנים להגדרה, ונותנים baseline ראשוני בלי תקופת לימוד.
חלופה של per-device baseline הייתה מדויקת יותר, כי printer, NAS ו־laptop לא מתנהגים אותו דבר, אבל דורשת זמן למידה ושמירת היסטוריה.
חלופה של EWMA הייתה טובה לזיהוי שינוי הדרגתי, אך מורכבת יותר ודורשת tuning כדי לא להיות רגישה מדי או אדישה מדי.
לכן thresholds מתאימים לשלב הנוכחי: O(1), ברורים מאוד, אבל צריך להודות שהם עלולים ליצור false positives וראוי לשדרג אותם בעתיד.
במערכת מלאה העלות הכוללת היא O(D), כי מבצעים את בדיקת הסף עבור כל מכשיר שמנותח.

### Threat intel set lookup

האלגוריתם בודק IP/domain/hash מול סט indicators מקומי שהורד מ־threat intelligence feeds.
הוא נבחר כי lookup ב־`set` הוא O(1) בממוצע, ולכן מתאים לנתיב מהיר של flow analysis ו־endpoint scanning.
חלופה של API call לכל אירוע הייתה נותנת מידע עדכני יותר, אבל הייתה איטית, יקרה, תלויה ברשת, ועלולה לחשוף metadata החוצה.
חלופה של Bloom filter הייתה חוסכת זיכרון ב־feed ענק, אך מוסיפה false positives מובנים ומיותרת עבור feeds בגודל סביר.
לכן cache מקומי עם set membership הוא הבחירה הנכונה: מהיר, עצמאי, פשוט לבדיקה, ועם tradeoff ברור של stale data עד refresh.
טעינת feed היא O(I_ioc), אבל לאחר הטעינה כל בדיקה בודדת היא O(1) בממוצע, ולכן זה מתאים ל־hot path.

### NVD caching

האלגוריתם מבצע lookup ל־NVD לפי service/software term ושומר תוצאות ב־cache עם TTL.
הוא נבחר כי CVE enrichment הוא network-bound ואיטי יחסית, ואין הצדקה לשלוח אותה שאילתה שוב ושוב בכל scan.
חלופה של local CVE database הייתה מהירה ועצמאית יותר, אבל דורשת הורדה, עדכון, indexing ותחזוקה משמעותית.
חלופה של commercial vulnerability scanner הייתה מדויקת יותר, אך חורגת מהיקף הפרויקט והופכת אותו תלוי במוצר חיצוני.
לכן NVD cache מתאים: הוא פשוט, שקוף, שומר על שימוש סביר ב־API, ומספק enrichment שימושי גם אם אינו מחליף scanner מקצועי.
חשוב לדייק: cache hit עדיין דורש בניית records מה־payload ולכן הוא O(R_cve), אבל הוא חוסך את העלות היקרה באמת שהיא HTTP/API latency.

### Banner grabbing regex

האלגוריתם מתחבר ל־port, קורא banner קצר ומנסה לחלץ service/version בעזרת regex patterns.
הוא נבחר כי זו דרך לא אגרסיבית יחסית לקבל version hints שיכולים לשפר CVE lookup.
חלופה של nmap service probes הייתה חזקה ומדויקת יותר, אבל מייצרת יותר traffic, דורשת dependency, ועלולה להיחשב intrusive יותר.
חלופה של CPE matching מלא הייתה משפרת התאמה ל־NVD, אבל דורשת normalization מורכב של vendor/product/version.
לכן regex banner grabbing מתאים לשלב הזה: פשוט, explainable, bounded בזמן, אך צריך להציג אותו כ־best-effort ולא כזיהוי שירות ודאי.
העלות החישובית היא קטנה, אבל זמן הקיר נשלט בעיקר על ידי socket timeout לכל port.

### Endpoint IOC scan

האלגוריתם סורק processes וחיבורים פעילים עם `psutil`, מחשב hashes לקבצים, ומשווה מול malicious indicators.
הוא נבחר כי הוא נותן triage מקומי שימושי אחרי network suspicion, בלי לטעון שהוא אנטי־וירוס מלא.
חלופה של YARA הייתה חזקה יותר לזיהוי artifacts לפי signatures, אבל דורשת rule management והרשאות קבצים רחבות יותר.
חלופה של EDR telemetry הייתה מקצועית בהרבה, אך דורשת kernel/userland agent עשיר, backend, policy engine ותחזוקה גדולה.
לכן IOC scan מתאים לפרויקט: O(Proc + Conn + Bytes_hash), פשוט להסבר, approval-gated, ומספק בדיקה המשכית אחרי network alert בלי להעמיס על הארכיטקטורה.
בניסוח מדויק יותר, `P` כאן אינו packets אלא `Proc`; העלות היא O(Proc + Conn + Bytes_hash), כאשר hashing של קבצים הוא החלק היקר ביותר.

## Tradeoff מרכזי

הפרויקט בוחר algorithms שהם explainable ולא black-box.
היתרון הוא שאפשר להגן על כל alert בבחינה, בקוד ריוויו או מול משתמש: איזה signal נראה, מה הסף, ומה הראיות.
החיסרון הוא שתוקפים מתקדמים יכולים לעקוף heuristics באמצעות jitter, encryption, legitimate infrastructure או traffic shaping.
לכן התוצאה הנכונה אינה “זיהינו בוודאות malware”, אלא “זיהינו signal שמצדיק בדיקה נוספת או endpoint scan מאושר”.

# Design Decisions and Architecture

## Layered Architecture

המערכת מחולקת לשכבות:

1. **Collection**: Scapy sniffing, router drivers, active discovery, endpoint agent.
2. **Normalization**: `PacketMetadata`, `DeviceSnapshot`, `UnifiedInventoryRecord`.
3. **Detection & Enrichment**: behavior analysis, threat intel, NVD.
4. **Action Orchestration**: jobs, approvals, endpoint driver.
5. **Interface**: Flask/PySide dashboards ו־OpenClaw adapter.

היתרון הוא שכל שכבה ניתנת להחלפה בלי לשבור את האחרות.

## Separation of Concerns

דוגמאות:

- `PacketSniffer` רק מחלץ metadata; הוא לא מחליט על סיכון.
- `BehaviorAnalyzer` מחזיר detections; הוא לא שומר DB.
- `AlertManager` שומר alerts; הוא לא מנתח packets.
- `OpenClawAdapter` מציג contract ל־AI; הוא לא יודע פרטים פנימיים של packet parsing.
- `EndpointActionDriver` מדבר עם agent; `AgentExecutor` מבצע בפועל.

זו הפרדה נכונה שמאפשרת בדיקות יחידה ותחזוקה.

## Extensibility

אפשר להוסיף יכולות בלי rewrite:

- Router חדש: להוסיף driver ולרשום אותו ב־factory.
- Detection חדש: להוסיף analyzer או להרחיב `BehaviorAnalyzer`.
- Threat feed חדש: להוסיף `ThreatIntelFeed`.
- Endpoint action חדש: להוסיף `AgentJobDefinition` ו־handler.
- UI חדש: לצרוך את אותו `BackendAdapter` או `OpenClawAdapter`.

## Testability

הפרויקט בנוי עם dependency injection בחלקים חשובים:

- fake NVD client.
- fake packet source.
- fake action manager.
- fake scan runner.
- temporary DB/cache paths.

זה מאפשר לבדוק לוגיקה בלי רשת אמיתית, בלי router אמיתי ובלי agent אמיתי.

# Agents and Agent Architecture

## אילו סוכנים קיימים בפרויקט

בפרויקט יש שני סוגי “סוכנים” עיקריים, וכל אחד פותר בעיה אחרת.
הראשון הוא `OpenClaw` כ־AI operator: זה אינו תהליך agent עצמאי בתוך הקוד, אלא שכבת adapter/operator שמאפשרת ל־AI חיצוני לעבוד מול הפרויקט בצורה מבוקרת.
הוא לא מריץ קוד שרירותי על endpoint, אלא משתמש ב־`OpenClawAdapter` וב־`OpenClawOperator` כדי להבין מצב רשת, לייצר המלצות, ולנהל approval workflow.
השני הוא `endpoint agent`: תהליך Flask קטן שרץ על מכונת יעד ומקבל jobs מאומתים מה־controller כדי לבצע פעולות מקומיות כמו endpoint scan, איסוף תהליכים, איסוף חיבורים ופעולות quarantine מוגבלות.
בנוסף קיימים router/action drivers, אבל הם אינם “agent” מלא; הם adapters שמבצעים פעולות מול ציוד רשת או endpoint agent.

## למה בכלל צריך סוכנים

בלי סוכנים, המערכת המרכזית יכולה לראות בעיקר metadata מהרשת ומהנתב, אבל לא יכולה לבדוק מה באמת קורה בתוך מכונת קצה.
לדוגמה, אם רואים beaconing או תקשורת ל־IP זדוני, packet metadata יכול להגיד שיש חשד, אבל לא איזה process יצר את החיבור.
ה־endpoint agent משלים את הפער הזה: הוא רץ מקומית, ולכן יכול לקרוא process list, network connections, file paths ו־hashes.
מצד שני, לא רוצים שה־AI או הדשבורד יפעלו ישירות על מכונות בלי בקרה, ולכן כל פעולה משמעותית עוברת דרך job, authentication, policy ו־approval.
הסוכנים נדרשים כדי להפוך את הפרויקט מכלי ניטור פסיבי למערכת investigation ו־response מבוקרת.

## OpenClaw AI Operator Agent

ה־OpenClaw-facing agent בנוי סביב `OpenClawAdapter` ו־`OpenClawOperator`.
ה־adapter מספק API יציב: `get_status`, `refresh_inventory`, `submit_scan`, `submit_remediation`, `approve_job`.
ה־operator בונה תמונת מצב: inventory, behavior evidence, pending approvals, recommendations, notifications ו־hourly loop.
כך ה־AI לא קורא קבצי JSON ישירות ולא מפעיל פונקציות פנימיות בצורה לא מבוקרת; הוא עובד מול contract שמגדיר מה מותר ומה דורש אישור.

היתרון המרכזי הוא safety: AI יכול לנתח, להסביר ולהמליץ, אבל disruptive actions נשארות approval-gated.
יתרון נוסף הוא modularity: אם משנים את `DeviceTracker`, את הדשבורד או את אופן שמירת jobs, ה־AI עדיין עובד מול אותו adapter.
החיסרון הוא שכבת abstraction נוספת: צריך לתחזק payload schema, לוודא שהוא לא מסתיר מידע חשוב, ולבדוק שה־summary לא יוצר תחושת ודאות מוגזמת.
החיסרון השני הוא latency: `get_status` יכול לכלול טעינת snapshot, jobs, alerts, router inventory ולעיתים hourly refresh, ולכן צריך cache וסימון freshness.
למרות החסרונות, השכבה הזו הכרחית כי AI security operator חייב גבולות פעולה ברורים ולא גישה חופשית לכל internals.

## Endpoint Agent

ה־endpoint agent נמצא תחת `agent/` ומורכב מ־`agent/api.py`, `agent/auth.py`, `agent/config.py`, `agent/executor.py` ו־`agent/models.py`.
הוא רץ כתהליך Flask עצמאי על מכונת יעד, חושף `/health`, `/metrics`, `/capabilities` ו־`/jobs/execute`, ומקבל jobs מה־controller דרך `EndpointActionDriver`.
לפני ביצוע job מתבצע authentication באמצעות Bearer token או JWT, אחר כך Pydantic מאמת את payload, ורק אז `AgentExecutor` בודק policy ומפעיל handler מתאים.
ה־executor לא מריץ arbitrary commands; הוא מוגבל לרשימת job definitions ידועה כמו `scan_endpoint`, `collect_processes`, `collect_connections`, `quarantine_process`, `quarantine_file`, `delete_file`.
זו בחירה מכוונת כדי לצמצם blast radius במקרה של טעות או ניצול.
חשוב לדייק: בקוד הנוכחי destructive jobs מוגדרים כברירת מחדל כמאופשרים ב־`AgentExecutionPolicy`, ולכן במסמך זה הם מוצגים גם כסיכון וגם כהמלצת שיפור ל־production hardening.

היתרון הוא visibility מקומית: agent יכול לראות תהליכים וחיבורים שלא ניתן לזהות בוודאות מה־network sensor.
יתרון נוסף הוא distributed architecture: כל endpoint יכול להריץ בדיקה על עצמו במקום שה־controller ינסה להתחבר מרחוק בצורה לא אמינה.
החיסרון הוא operational overhead: צריך לפרוס agent, להגדיר token, לוודא firewall/routing, ולתחזק גרסאות.
חיסרון נוסף הוא security risk: agent שמקבל jobs יכול להפוך ליעד תקיפה, ולכן חייבים authentication, policy, allowed roots, TLS/JWT ו־audit.
לכן ה־endpoint agent צריך להיתפס כ־controlled execution surface ולא כ־remote shell.

## Controller-to-Agent Workflow

ה־workflow מתחיל כאשר המערכת מזהה מכשיר מסוכן או חשוד, למשל בגלל threat intel hit, CVE חשוף או beaconing.
ה־OpenClaw operator או הדשבורד יוצרים recommendation ל־`submit_scan`, אבל ה־scan נוצר כ־`EndpointJob` עם `approval_status=pending`.
רק לאחר אישור, `ActionManager.execute_job` בודק שה־job מאושר, בונה `DeviceProfile`, ומשתמש ב־`EndpointActionDriver` כדי לשלוח HTTP request ל־endpoint agent.
ה־agent מאמת את ה־request, מפעיל את ה־job, מחזיר result, וה־controller שומר `EndpointJobResult` ב־SQLite.
החלוקה הזו יוצרת audit trail ברור: מי ביקש, מה התבקש, מי אישר, מה בוצע, ומה הייתה התוצאה.
אם מוגדר fixed agent target, ה־controller עשוי לשלוח jobs לאותו agent קבוע; אם לא, הוא מנסה לבנות target לפי IP של המכשיר וה־port המוגדר.
לכן לא נכון להניח שכל מכשיר ברשימת inventory מנוהל על ידי agent, אלא רק מכשיר שיש לו agent reachable או target מוגדר.

## יתרונות הסוכנים

| יתרון | הסבר |
|---|---|
| הפרדת סמכויות | AI ממליץ ומנהל context, endpoint agent מבצע רק jobs מוגדרים. |
| בדיקה מקומית | agent רואה processes/connections שאינם גלויים מה־network monitor. |
| Approval workflow | פעולות מסוכנות לא מתבצעות אוטומטית. |
| Extensibility | אפשר להוסיף job type חדש בלי לשנות את כל הדשבורד או OpenClaw adapter. |
| Observability | jobs/results/metrics מספקים traceability. |
| Portability | agent Flask קטן יכול לרוץ על מכונות שונות עם config דרך environment. |

## חסרונות וסיכונים של הסוכנים

| חיסרון | משמעות |
|---|---|
| Attack surface נוסף | כל service שמאזין ברשת צריך hardening. |
| Deployment complexity | צריך להתקין agent, להגדיר token, port ו־firewall. |
| Token management | token סטטי או משותף יכול להפוך לסיכון אם דולף. |
| Partial visibility | agent רואה רק את המכונה שעליה הוא רץ, ולא מכונות ללא agent. |
| Privilege limitations | בלי הרשאות מתאימות, `psutil` או file operations עלולים להיכשל. |
| False sense of control | agent scan אינו EDR מלא ואינו מוכיח שאין malware. |

## למה לא לבנות את זה בלי agent

אפשר היה לבנות את הפרויקט כמערכת ניטור רשת בלבד, בלי endpoint agents.
זה היה מפשט deployment ומקטין attack surface, אבל היה משאיר את המערכת ללא יכולת לענות על שאלות כמו “איזה process פתח את החיבור החשוד?”.
אפשר היה גם להריץ SSH מרחוק במקום agent, אבל זה היה מסוכן יותר, פחות portable, וקשה יותר לשלוט ב־allowed actions.
אפשרות אחרת הייתה להשתמש ב־EDR מסחרי, אבל זה חורג מהיקף הפרויקט ומבטל את הערך של בניית orchestration עצמאי.
לכן agent מוגבל ומאומת הוא tradeoff נכון: יותר מורכב מניטור פסיבי, אבל הרבה יותר שימושי ל־investigation ו־response.

## איך הסוכנים צריכים להשתפר בעתיד

ה־endpoint agent צריך לעבור להקשחה חזקה יותר לפני שימוש production: HTTPS או mTLS, tokens נפרדים לכל endpoint, JWT קצר־חיים, destructive jobs disabled by default, ו־allowed file roots חובה.
כדאי גם להוסיף agent registration כדי שה־controller ידע אילו מכשירים באמת מנוהלים ולא יניח ש־fixed target מייצג את כל הרשת.
שיפור נוסף הוא heartbeat חתום מה־agent ל־controller, כולל hostname, IPs, capabilities ו־version, כדי לשפר inventory confidence.
אפשר להוסיף job queue אמיתי במקום synchronous HTTP execution אם רוצים scale, retries ו־offline handling.
עם זאת, queue מלאה או message broker יוסיפו מורכבות משמעותית, ולכן כרגע HTTP jobs פשוטים מתאימים לשלב הפרויקט.

# Code Walkthrough by Module and File

הסקירה הבאה עוברת על הקוד לפי מודולים וקבצים, ברמת blocks לוגיים: imports, constants, models, classes, public methods ו־private helpers.
היא לא מפרשת כל שורת import בנפרד, כי זה היה יוצר רעש, אבל היא כן מסבירה מה תפקיד כל קובץ, למה החלוקה נעשתה כך, ומה היו חלופות אפשריות.
בכל מקום שבו יש השפעה על ביצועים, מצוין runtime עיקרי והאם אפשר לשפר אותו.

## Entry Points and Composition

### `main.py`

`main.py` הוא ה־composition root של ה־advanced monitor: הוא בונה `SecurityMonitor` ומחבר אליו `PacketSniffer`, `DeviceTracker`, `BehaviorAnalyzer`, `NVDClient`, `VulnerabilityCorrelator` ו־`AlertManager`.
זו חלוקה נכונה כי ה־entrypoint אחראי על wiring, אבל לא על detection logic; כך אפשר לבדוק כל רכיב בנפרד עם fake dependencies.
חלופה הייתה ליצור singletons גלובליים בתוך כל מודול, אבל זה היה מקשה על tests, מחליש isolation ומערבב configuration עם business logic.
חלופה אחרת הייתה framework dependency injection מלא, אבל עבור פרויקט Python קטן זה היה מוסיף מורכבות בלי תועלת מספקת.
זמן הריצה של `build_monitor` עצמו הוא O(1), והעבודה האמיתית מתרחשת ב־`run_once`, שתלויה במספר packets, devices ו־services.

### `guardian_main.py`

`guardian_main.py` מוסיף מעטפת production-like ל־backend: parsing של flags, signal handling, loop מחזורי ו־graceful shutdown.
הסיבה להפריד אותו מ־`main.py` היא ש־`main.py` בונה את המערכת, בעוד `guardian_main.py` מנהל lifecycle של תהליך רץ.
חלופה הייתה לשים loop ו־signal handling בתוך `SecurityMonitor`, אבל זה היה מזהם את מחלקת הדומיין בפרטים של CLI ותהליך.
חלופה של scheduler חיצוני כמו systemd timer או cron הייתה אפשרית, אבל הייתה מוציאה חלק מההתנהגות מחוץ לפרויקט ומקשה על הדגמה עצמאית.
runtime לכל cycle הוא runtime של `monitor.run_once`; הלולאה עצמה O(1), וה־sleep מחולק לשניות כדי להגיב מהר יותר ל־SIGINT/SIGTERM.

### `gui_main.py` ו־`gui/app.py`

`gui_main.py` הוא wrapper ל־web dashboard ומייצא `create_app`/`main`, בעוד `gui/app.py` מאתחל את אפליקציית PySide6 desktop.
החלוקה קיימת כדי לאפשר שני entrypoints שונים: web dashboard דרך Flask ו־desktop dashboard דרך Qt, בלי לערבב dependencies.
חלופה הייתה קובץ GUI אחד גדול שמכיל גם Flask וגם PySide, אבל זה היה יוצר coupling בין שני ממשקים שונים ומקשה על בדיקות.
חלופה של UI framework יחיד הייתה פשוטה יותר, אך הפרויקט בפועל תומך גם web וגם desktop ולכן runtime helpers משותפים עדיפים.
ה־bootstrap עצמו O(1); העלות האמיתית מגיעה מטעינת snapshot, בניית payload, ורענון סריקות.

### `openclaw_adapter.py`

הקובץ העליון `openclaw_adapter.py` הוא stable import path שמייצא מחדש את `integration.openclaw_adapter`.
זו החלטה של compatibility: אם הקוד הפנימי זז, OpenClaw או tests עדיין יכולים לייבא מאותו נתיב יציב.
חלופה הייתה לאפשר imports ישירות רק מתוך `integration/`, אבל אז כל refactor היה עלול לשבור consumers.
חלופה אחרת הייתה package מלא עם namespace רשמי, אך לפרויקט skill מקומי wrapper קטן מספיק.
runtime הוא O(1) בייבוא, והערך העיקרי הוא API stability ולא ביצועים.

## Models and Utilities

### `models/entities.py`

`models/entities.py` מכיל את מודלי הדומיין הפנימיים: packet metadata, device snapshot, CVE, detection, alert, endpoint job ו־remediation request.
הקובץ נבנה כקובץ מודלים מרכזי כדי שה־core, detection, integrations וה־agent ידברו באותה שפה ולא יעבירו dicts לא מוגדרים.
חלופה הייתה לפזר כל dataclass ליד המודול שמשתמש בו, אבל אז היו נוצרים imports מעגליים ושדות כפולים בין שכבות.
חלופה של Pydantic לכל המודלים הייתה נותנת validation, אבל מוסיפה overhead ב־hot path של packet processing.
המודלים עצמם O(1) ליצירה, חוץ משדות list/dict שמועתקים או נבנים לפי גודל payload.

### `models/gui_models.py`

`models/gui_models.py` מגדיר view models לדשבורד: `DeviceView`, `VulnerabilityView`, `NetworkSummaryView`, `SecuritySnapshotView`.
ההפרדה ממודלי הדומיין חשובה כי UI צריך שדות תצוגה כמו `last_seen_display`, `exposure_summary` ו־`primary_identifier`, שאינם שייכים ל־core detection.
חלופה הייתה להשתמש ישירות ב־`DeviceSnapshot`, אבל אז UI היה צריך לדעת איך להציג סיכונים, CVEs ו־router metadata.
חלופה אחרת הייתה להחזיר dicts מה־adapter, אך dataclasses נותנים typing ושמות שדות יציבים.
runtime של יצירת view models הוא O(V) לפי מספר vulnerabilities/fields, והוא זניח ביחס לסריקה או enrichment.

### `models/database.py`

`models/database.py` מגדיר SQLModel tables עבור alerts, endpoint jobs ו־job results.
הקובץ מבודד persistence schema משאר המערכת, כך ש־`AlertManager` ו־`EndpointJobStore` לא צריכים להגדיר טבלאות בעצמם.
חלופה הייתה לכתוב SQL גולמי בכל repository, אך זה היה מגדיל שכפול וסיכון לשגיאות.
חלופה של ORM מלא וכבד יותר הייתה אפשרית, אבל SQLModel מספיק ונותן typing יחד עם SQLAlchemy.
runtime של `init_db` תלוי במספר הטבלאות והוא קטן; שאילתות jobs הן O(J) כאשר לא מוסיפים pagination/indexing מתקדם.

### `utils/config.py`

`utils/config.py` מרכז את הגדרות NVD, thresholds, storage ו־network ranges.
הבחירה ב־dataclasses immutable (`frozen=True`) מונעת שינוי מקרי של configuration בזמן ריצה, וזה חשוב במערכת security שבה thresholds צריכים להיות צפויים.
חלופה הייתה לקרוא ישירות מ־JSON בכל מודול, אבל זה היה מפזר parsing ו־defaults וגורם לחוסר עקביות.
חלופה של environment-only config הייתה פשוטה ל־deployment אך פחות נוחה להגדרות מורכבות כמו detection thresholds.
טעינת config היא O(K) לפי מספר השדות בקובץ, וזניחה; השיפור האפשרי הוא validation קשיח יותר עם Pydantic אם רוצים production hardening.

### `utils/storage.py`

`JSONStorage` מספק abstraction קטן לקריאה וכתיבה של JSON files.
הוא נבחר כדי שלא כל מודול יטפל בנפרד ב־path opening, default empty dict ו־encoding.
חלופה הייתה להשתמש ישירות ב־`json.load`/`json.dump` בכל קובץ, אבל זה היה יוצר קוד כפול ומקשה על שינוי storage בעתיד.
חלופה של repository לכל סוג קובץ הייתה typed יותר, אך יותר כבדה עבור cache/state פשוטים.
runtime קריאה/כתיבה הוא O(S) לפי גודל הקובץ; עבור caches גדולים אפשר לשפר עם SQLite או append-only log, אבל זה דורש עבודה בינונית.

### `utils/logging.py`

`utils/logging.py` מגדיר structured logging בסיסי עם fallback רגיל.
הסיבה לקובץ ייעודי היא שהרבה רכיבים צריכים logging אחיד בלי שכל אחד יגדיר format בעצמו.
חלופה הייתה `print`, אך בכלי סייבר צריך timestamps, levels ושדות structured כדי לבצע troubleshooting.
חלופה של logging framework מורכב יותר הייתה אפשרית, אבל היתה מוסיפה dependency ותצורה ללא צורך מיידי.
runtime של logging תלוי בכמות האירועים וב־sink; במקומות עם packets רבים חשוב לא לבצע logging verbose ב־hot path.

## Core Monitoring Pipeline

### `core/base.py`

`core/base.py` מגדיר abstract interfaces: packet source, vulnerability client, analyzer ו־alert sink.
זו שכבת contract שמאפשרת ל־`SecurityMonitor` לעבוד מול abstraction ולא מול implementations קשיחים.
חלופה הייתה לייבא ישירות `PacketSniffer` או `NVDClient` בכל מקום, אבל אז tests היו צריכים רשת אמיתית או Scapy אמיתי.
חלופה של Protocols מ־typing הייתה פחות כבדה מ־ABC, אבל ABC מבהיר במפורש שהמחלקה היא interface.
אין runtime משמעותי לקובץ עצמו; היתרון הוא testability ו־dependency inversion.

### `core/packet_sniffer.py`

`PacketSniffer` אחראי רק על Scapy capture והמרת packets ל־`PacketMetadata`.
החלוקה הזו מכוונת: packet parsing נשאר מבודד, והחלטות סיכון מתבצעות במודולים אחרים.
חלופה הייתה לבצע detection בתוך callback של Scapy, אבל אז parsing, state ו־alerting היו מתערבבים והקוד היה קשה לבדיקה.
חלופה של שמירת full packets הייתה מאפשרת forensic analysis, אך הייתה פוגעת בפרטיות וב־storage.
runtime הוא O(P_pkt) למספר packets שנלכדו, עם O(1) extraction לכל packet; אפשר להקטין עבודה בעזרת BPF filter צר יותר, וזה שינוי קל יחסית.

### `core/device_tracker.py`

`DeviceTracker` מנהל זהות מכשירים והיסטוריה התנהגותית לפי IP/MAC/hostname.
הוא משתמש ב־indexes כדי לקבל O(1) average lookup, ובמקביל נזהר לא למזג MACs שונים בצורה אגרסיבית מדי.
חלופה הייתה model פשוט לפי IP בלבד, אבל היא הייתה נשברת ב־DHCP, NAT פנימי, IPv6 ו־MAC randomization.
חלופה של identity graph הייתה עשירה יותר, אך הייתה דורשת אלגוריתם merge מסובך והרבה יותר בדיקות.
runtime של update הוא O(1) ברוב המקרים, אבל merge profiles כולל מיון histories ולכן יכול להיות O(H log H); זה נדיר יחסית ואפשר לשפר עם deque/ordered append אם יהיה צורך.

### `core/packet_processor.py`

`PacketProcessor` מנתח raw packets לזיהוי ARP/NDP spoofing ו־Wi-Fi deauth flood.
הקובץ מופרד מ־`PacketSniffer` כי sniffing הוא collection, בעוד spoof/deauth הם detection עם state.
חלופה הייתה לשים את זה ב־`BehaviorAnalyzer`, אבל `BehaviorAnalyzer` עובד על metadata/snapshots ולא על שכבות Scapy כמו ARP/Dot11.
חלופה של rule engine כללי הייתה גמישה יותר, אך מוגזמת לכמות קטנה של L2 detections explainable.
runtime הוא O(1) לכל packet ברוב המסלולים; cleanup של claims הוא O(C_claims) פעם בשעה, ואפשר לשפר עם heap/TTL map אבל אין צורך ברשת קטנה.

### `core/security_monitor_app.py`

`SecurityMonitor` הוא orchestrator של ה־advanced pipeline: sniff, update tracker, analyze, correlate CVEs, build alerts ו־emit.
הוא לא מכיל detection logic בעצמו, וזה נכון כי אחרת המחלקה הייתה הופכת ל־God Object.
חלופה הייתה pipeline פונקציונלי טהור, אבל מחלקה עם dependencies injected יותר נוחה להרצה חוזרת ולבדיקות.
חלופה של event bus הייתה מתאימה למערכת גדולה יותר, אך כאן היא הייתה מסבכת זרימה פשוטה.
runtime של `run_once` הוא O(P + D*A + S*NVD), כאשר P packets, D devices, A analyzers/checks, ו־S services; NVD יכול להיות network-bound אך cache מקטין עלות.

### `core/alert_manager.py`

`AlertManager` בונה `Alert` מ־`Detection` ומ־CVE records ושומר אותו ל־SQLModel DB.
הוא מופרד מה־analyzer כי detection לא צריך לדעת איפה ואיך שומרים alerts.
חלופה הייתה שה־analyzer יחזיר dict מוכן ל־DB, אבל זה היה קושר detection schema ל־storage schema.
חלופה של publish ל־message queue הייתה scalable יותר, אך לא מוצדקת לפרויקט מקומי.
runtime של `emit` הוא O(A) לפי מספר alerts, עם עלות DB commit; אפשר batch optimize או async write אם alert volume יגדל.

### `detection/behavior_analyzer.py`

`BehaviorAnalyzer` מכיל heuristics התנהגותיים: connection volume, bandwidth, DNS entropy, beaconing ו־DNS failures.
הוא נפרד מה־core כי detection rules הן שכבה שונה מ־collection/state management.
חלופה הייתה ML anomaly detector, אבל זה היה דורש training data, evaluation ו־explainability מורכבת.
חלופה של rules בקובץ YAML הייתה גמישה למשתמשים, אך פחות type-safe וקשה יותר לבדוק חישובים כמו entropy/stddev.
runtime משתנה לפי rule: thresholds הם O(1), DNS entropy הוא O(Q_dns×L_domain), ו־beaconing הוא O(K_dest + T_dest) לכל מכשיר בחלון; אפשר לשפר עם rolling stats, אך זה דורש עבודה בינונית.

### `detection/vulnerability_correlator.py`

`VulnerabilityCorrelator` מעלה confidence כאשר detection קשור לשירות שיש עליו CVEs.
הוא מופרד כי correlation אינה detection ראשוני ואינה alert persistence; היא שכבת risk enrichment.
חלופה הייתה לחשב risk בתוך `BehaviorAnalyzer`, אבל זה היה מחבר behavior logic ל־NVD ול־CVSS.
חלופה של scoring engine מורכב הייתה מאפשרת weighted risk policy, אך כרגע נוסחה קטנה וקלה להסבר עדיפה.
runtime הוא O(D + C) עבור detections ו־CVEs קשורים; אפשר להרחיב למודל scoring טוב יותר בלי לשנות את analyzer.

### `core/flow_security_monitor.py`

`FlowSecurityMonitor` הוא pipeline legacy/GUI שמנתח normalized flows, מסיק services, בודק threat intel, מבצע active service identification ומייצר JSON report.
הקובץ גדול יחסית כי הוא משלב כמה concerns: service inference, risk engine, device aggregation ו־report generation.
חלופה טובה יותר בעתיד תהיה לפצל אותו ל־`ServiceInferenceEngine`, `RiskEngine`, `FlowAggregator`, `ReportBuilder`, כאשר שני הראשונים כבר קיימים חלקית.
הסיבה שהוא נשאר כך היא compatibility עם GUI ו־legacy flow path, והפיצול המלא היה דורש שינוי tests ו־adapters.
runtime הוא O(F) ל־`analyze_flow`, ו־`generate_report` הוא בערך O(D×(Ports_open + S + CVE lookup)); אפשר לשפר עם indexing ו־parallel banner grabbing, אך זה דורש עבודה בינונית וזהירות לא להרעיש ברשת.

### `core/flow_processor.py`

`FlowProcessor` הוא pipeline נוסף לעיבוד flows, enrichment של device profiles וזיהוי C2 communication מול threat intel.
הוא דומה חלקית ל־`FlowSecurityMonitor`, ולכן נראה כמו שכבת מעבר/legacy compatibility יותר מאשר המסלול היחיד.
חלופה הייתה לאחד אותו לתוך `FlowSecurityMonitor`, אבל זה היה עלול לשבור tests או callers קיימים.
חלופה של מחיקתו הייתה מנקה את הקוד, אך רק אחרי migration מלא ובדיקת שימושים.
runtime של `process_flow` הוא O(1) פלוס threat lookup, ו־`enrich_profiles` הוא O(D*P_open_ports*CVE lookup); אפשר לצמצם כפילות בארכיטקטורה בעבודה בינונית.

### `core/active_scanner.py`

`ActiveServiceIdentifier` מבצע banner grabbing קצר ומנסה לזהות service/version בעזרת regex.
הוא נפרד כי active probing הוא פעולה שונה מ־passive observation ודורשת timeout וטיפול בכישלונות.
חלופה של nmap הייתה מדויקת יותר, אבל מוסיפה dependency חיצוני ויכולה להיחשב אגרסיבית יותר.
חלופה של לא לבצע active scan בכלל הייתה בטוחה ושקטה יותר, אך הייתה מפחיתה דיוק CVE enrichment.
runtime הוא O(ports * timeout) במקרה הגרוע; אפשר להריץ במקביל, אך זה דורש rate limiting כדי לא לייצר עומס או false alarms.

### `core/endpoint_scanner.py`

`EndpointScanner` סורק processes וחיבורי רשת מקומיים ומשווה hash/IP מול threat intel manager.
הוא מופרד מה־agent executor כדי שה־scanner יהיה reusable גם ללא HTTP agent.
חלופה הייתה לשים את הסריקה ישירות בתוך `AgentExecutor`, אבל אז אי אפשר היה לבדוק או להשתמש בה בנפרד.
חלופה של YARA/EDR הייתה חזקה יותר, אך משמעותית מורכבת יותר ודורשת signatures והרשאות עמוקות.
runtime הוא O(Proc + Conn + Bytes_hash); אפשר לשפר עם hash cache לפי path/mtime, וזה שינוי בינוני עם השפעה טובה.

### `core/job_store.py`

`EndpointJobStore` הוא repository עבור endpoint jobs ו־results.
הוא מבודד CRUD של jobs מה־`ActionManager`, כך שה־manager עוסק ב־workflow ולא בפרטי SQL.
חלופה של JSON job store הייתה פשוטה, אבל פחות טובה לעדכונים, status transitions ו־result replacement.
חלופה של PostgreSQL הייתה טובה ל־multi-user production, אך מיותרת לפרויקט מקומי.
runtime של יצירת/עדכון job הוא O(1) מול DB, ו־`list_jobs` הוא O(J); pagination/indexing יהיו שיפור קל אם מספר jobs יגדל.

### `core/action_manager.py`

`ActionManager` הוא orchestrator של פעולות: טעינת config, router drivers, endpoint driver, router inventory cache, יצירת jobs, approval, execution ו־remediation.
הקובץ גדול כי הוא מרכז policy-sensitive workflow; היתרון הוא שכל פעולה משנת מצב עוברת דרך שער אחד.
חלופה הייתה לפצל ל־`RouterInventoryService`, `EndpointJobService`, `ApprovalService`, `ConfigResolver`, וזה אכן יהיה שיפור תחזוקתי בעתיד.
הסיבה שלא לפצל מוקדם מדי היא שמדובר בפרויקט skill קטן, ופיצול יתר היה מקשה להבין את flow מקצה לקצה.
runtime תלוי בפעולה: router inventory הוא O(R*C) לפי routers ו־clients עם cache, job CRUD O(1), execution network-bound; פיצול השירותים לא ישפר runtime משמעותית אלא בעיקר maintainability.

### `core/drivers/*`

`core/drivers/base.py`, `factory.py`, `endpoint_action_driver.py`, `xiaomi_be6500_driver.py`, `tplink_archer_driver.py` ו־`web_ui_router_driver.py` מממשים Strategy/Driver pattern.
ה־base class מגדיר contract, ה־factory יוצר driver לפי model, וה־drivers עצמם מכילים את הפרטים הטכניים של endpoint/router מסוים.
חלופה הייתה if/else גדול בתוך `ActionManager` עבור כל router model, אבל זה היה הופך כל הוספת router לשינוי בקוד מרכזי ומסוכן.
חלופה של plugin discovery דינמי מלאה הייתה גמישה יותר, אך דורשת packaging ו־security model שלא נדרשים כרגע.
runtime של factory הוא O(1) עבור lookup; runtime של driver הוא network/browser-bound, והאופטימיזציה העיקרית היא caching, timeouts, ו־לא לבצע Selenium כשאפשר API ישיר.

### `core/api_security.py`, `core/captive_portal.py`, `core/management_portal.py`

`api_security.py` מרכז API key ו־router password handling, כדי שסודות לא יתפזרו בקוד.
`captive_portal.py` ו־`management_portal.py` מספקים Flask portals לניהול/דשבורד, עם route registration מופרד.
חלופה הייתה שכל route יבדוק secrets בעצמו, אבל זה היה מגדיל סיכון לשכוח בדיקה באחד הנתיבים.
חלופה של framework auth מלא הייתה חזקה יותר, אך עבור API פנימי קטן helper מרכזי מספיק בשלב הזה.
runtime של auth check הוא O(1); הסיכון אינו ביצועים אלא hardening, ולכן שיפור עתידי הוא middleware/auth decorator אחיד.

## Agent Package

### `agent/config.py`

`agent/config.py` מגדיר server config ו־execution policy דרך environment variables.
הפרדה זו חשובה כי endpoint agent רץ על מכונה אחרת, וצריך לשלוט ב־host/port/destructive jobs/allowed roots בלי לשנות קוד.
חלופה של config JSON מקומי הייתה אפשרית, אך secrets/policy ב־env נפוצים יותר ל־deployment ומונעים commit מקרי.
חלופה של hardcoded defaults בלבד הייתה פשוטה אך מסוכנת, במיוחד עבור destructive actions.
runtime של טעינת config הוא O(R) לפי allowed roots; path normalization חשוב יותר מביצועים כאן.

### `agent/auth.py`

`AgentAuth` תומך ב־Bearer token וגם JWT secret אם זמין.
הסיבה להפריד auth מה־Flask routes היא שה־authorization logic ניתנת לבדיקה בלי web server.
חלופה הייתה decorator ישיר בתוך `agent/api.py`, אבל זה היה מערבב parsing, crypto ו־HTTP handling.
חלופה של mTLS בלבד הייתה בטוחה יותר ל־production, אך קשה יותר להדגמה מקומית.
runtime של Bearer compare הוא O(T) לאורך token, ו־JWT decode תלוי בגודל token; צוואר הבקבוק האמיתי הוא אבטחת transport ולא חישוב.

### `agent/models.py`

`AgentJobRequest` ו־`AgentExecutionResult` הם Pydantic models שמגדירים את חוזה ה־API בין controller ל־agent.
זה מונע מצב שבו payload שבור מגיע ל־executor וגורם לשגיאה מאוחרת או לפעולה לא צפויה.
חלופה של dict חופשי הייתה גמישה יותר, אך מסוכנת בגבול חיצוני שמבצע פעולות מקומיות.
חלופה של dataclass הייתה פחות מתאימה כי היא לא עושה validation אוטומטי ל־JSON.
runtime validation הוא O(size of payload), וזה מחיר קטן ביחס לחשיבות הבטיחות.

### `agent/api.py`

`agent/api.py` יוצר Flask app עם routes ל־health, metrics, capabilities ו־jobs/execute.
הקובץ משמש boundary ברור: HTTP נכנס, auth נבדק, Pydantic validate מתבצע, ורק אז `AgentExecutor` מקבל job.
חלופה הייתה לחשוף executor ישירות דרך RPC או socket custom, אבל Flask פשוט, מוכר וקל לבדיקה.
חלופה של FastAPI הייתה נותנת schema אוטומטי, אך מוסיפה dependency ושינוי framework שאינו חיוני כרגע.
runtime של request הוא O(payload validation + job execution); עבור health/metrics הוא O(1).

### `agent/executor.py`

`AgentExecutor` מחזיק registry פנימי של job definitions וממפה `job_type` ל־handler.
זו צורה של Command pattern: כל job הוא פקודה bounded עם metadata כמו destructive/requires_psutil/requires_file_path.
חלופה של if/else גדול הייתה פשוטה בהתחלה, אך קשה יותר להרחבה ולתיאור capabilities.
חלופה של dynamic plugin execution הייתה גמישה אך מסוכנת מאוד, כי endpoint agent לא צריך להריץ arbitrary code.
runtime של lookup כרגע O(K) לפי מספר job definitions; אפשר להפוך ל־dict O(1) בקלות, אבל K קטן ולכן זה לא צוואר בקבוק.

### `agent/main.py` ו־`agent/wsgi.py`

`agent/main.py` מפעיל את Flask agent לפי environment config, ו־`agent/wsgi.py` מאפשר הרצה דרך WSGI server.
הפרדה זו מאפשרת גם development CLI וגם deployment production-like בלי לשנות את ה־API app.
חלופה הייתה להריץ תמיד `app.run`, אבל WSGI entrypoint חשוב אם רוצים waitress/gunicorn/uWSGI.
חלופה של server embedded אחר הייתה אפשרית, אך Flask ecosystem מספיק לפרויקט.
runtime startup הוא O(1); ביצועים בזמן אמת תלויים ב־Flask server ובסוג jobs שמריצים.

## Integration and OpenClaw Layer

### `integration/unified_inventory.py`

`unified_inventory.py` מאחד מקורות discovery שונים לרשומות inventory עקביות עם confidence ו־active status.
הקובץ כולל normalization, merge rules, guardrails נגד weak-only aliases, בחירת IP ראשי וסינון רשומות רעש.
חלופה הייתה לתת לדשבורד להציג כל מקור בנפרד, אך זה היה מבלבל משתמשים ומייצר כפילויות.
חלופה של merge אגרסיבי לפי IP הייתה קצרה יותר, אבל מסוכנת בגלל DHCP reuse ו־observations חלשים.
runtime הוא O(N_obs²) בגלל `_merge_record` שסורק רשומות קיימות; אפשר לשפר ל־O(N_obs) עם indexes לפי MAC/IP, וזה דורש עבודה בינונית וזהירות לשמר את כללי confidence.

### `integration/backend_adapter.py`

`BackendAdapter` מתרגם backend JSON/router inventory/mock data ל־`SecuritySnapshotView` ו־`DeviceView`.
הוא משמש Data Mapper בין עולם backend גולמי לבין UI/OpenClaw payloads.
חלופה הייתה שה־GUI יקרא JSON ישירות, אבל אז לוגיקת normalization ותצוגה הייתה מפוזרת בין UI components.
חלופה של API server בלבד הייתה נקייה יותר, אך הפרויקט תומך גם desktop וגם web מקומיים ולכן adapter משותף עדיף.
runtime הוא O(D + V) לפי devices ו־vulnerabilities, עם merge inventory שמוסיף O(N_obs²); אפשר לשפר עם indexing אבל רוב העלות ברשת קטנה זניחה.

### `integration/scan_service.py`

`scan_service.py` מריץ snapshot scan שמשלב passive sniffing, active ARP discovery, neighbor cache, optional arp-scan, SSDP/mDNS ו־hostname enrichment.
הקובץ ארוך כי הוא מתמודד עם platform-specific discovery, subprocess parsing, multicast probing ו־Scapy active scan.
חלופה הייתה להשתמש ב־nmap/arp-scan בלבד, אבל אז הפרויקט היה תלוי בכלים חיצוניים והרשאות משתנות.
חלופה של router-only inventory הייתה נקייה יותר, אבל לא עובדת כאשר אין router driver או כאשר router API חסר.
runtime הוא O(P_pkt + T_scan×H + subprocess outputs + multicast responses), כאשר `T_scan` הוא מספר scan targets ו־`H` מוגבל ל־256 hosts; אפשר לשפר במקביליות או router-priority, אך צריך להיזהר מעומס וסריקה אגרסיבית.

### `integration/openclaw_adapter.py`

`OpenClawAdapter` הוא Facade/Adapter שמציג ל־OpenClaw פעולות יציבות: status, list devices, list alerts, refresh inventory, submit scan/remediation, approve job.
הוא מבודד את ה־AI מה־internals של GUI, DB, router drivers ו־endpoint agents.
חלופה הייתה לתת ל־AI לקרוא files או לקרוא לכל מודול ישירות, אבל זה היה שברירי ומסוכן מבחינת approval policy.
חלופה של API HTTP מלא ל־OpenClaw הייתה אפשרית, אך בתוך skill מקומי adapter Python ישיר פשוט יותר.
runtime של status הוא O(D + A + J) בתוספת hourly scan אם due; actions עצמן לרוב O(1) עד שלב execution שהוא network-bound.

### `integration/openclaw_operator.py`

`OpenClawOperator` מנהל operator loop: hourly discovery, notifications, cooldowns, recommendations, pending approvals ו־operator summary.
הוא נפרד מה־adapter כי adapter הוא API contract, בעוד operator הוא policy/orchestration brain.
חלופה הייתה לשים את כל ה־logic ב־OpenClawAdapter, אבל זה היה מנפח את ה־adapter ומקשה להבדיל בין API לבין החלטות.
חלופה של scheduler חיצוני הייתה טובה production-wise, אך פחות portable בתוך skill.
runtime של `build_status` הוא O(D + A + J + E), כאשר D devices, A alerts, J jobs, E events; cooldown lookup הוא O(1) לכל fingerprint.

### `integrations/nvd_client.py`

`NVDClient` מטפל ב־NVD REST lookup, retries, normalization ו־cache.
הוא מבודד external API dependency כך ששאר הקוד עובד מול `AbstractVulnerabilityClient`.
חלופה הייתה lookup ישיר מתוך risk engine, אבל זה היה מערבב scoring עם HTTP ו־cache.
חלופה של local CVE mirror הייתה מהירה יותר, אך דורשת storage ועדכון משמעותיים.
runtime עם cache הוא O(R) למספר records שחוזרים; בלי cache הוא network-bound, ולכן cache TTL הוא החלטה חשובה לביצועים.

### `integrations/threat_intel_client.py` ו־`integrations/threat_intel_manager.py`

`ThreatIntelClient` הוא client פשוט ל־IP blocklist, ו־`ThreatIntelManager` הוא גרסה כללית יותר שתומכת IP/domain/hash feeds ופורמטים שונים.
הפיצול משקף התפתחות: client פשוט למסלול legacy ו־manager מורחב ל־endpoint IOC scanning.
חלופה הייתה לאחד אותם מיד, וזה כנראה שיפור תחזוקתי עתידי, אבל צריך לבדוק לא לשבור tests ו־callers.
חלופה של API lookup בזמן אמת הייתה עדכנית יותר, אך איטית ופחות פרטית.
runtime של feed parsing הוא O(I) לפי מספר indicators, ו־lookup הוא O(1) עם set; איחוד המימושים יקטין כפילות אך לא ישנה runtime מהותית.

## GUI Layer

### `gui/runtime.py`

`gui/runtime.py` מכיל helpers משותפים ל־web ול־desktop: בניית adapter, serialization, endpoint summaries, agent probing ו־alerts payload.
הסיבה לקובץ הזה היא למנוע כפילות בין `gui/web.py` לבין `gui/main_window.py`.
חלופה הייתה שכל UI יבנה payload בעצמו, אבל אז שדה כמו `agent_status` או `exposure_summary` היה מתנהג אחרת בין ממשקים.
חלופה של backend API בלבד הייתה נקייה, אבל desktop app עדיין צריך model מקומי בלי HTTP.
runtime הוא O(D + J) לבניית endpoints/jobs; agent probing יכול להיות network-bound ולכן יש cache ב־`ActionManager`.

### `gui/web.py`

`gui/web.py` בונה Flask dashboard, routes ל־dashboard refresh, auto-scan, endpoints, router clients ו־jobs.
הקובץ כולל גם `WebAutoScanController`, שמנהל thread רקע עם persisted settings.
חלופה הייתה לפצל routes ל־blueprints, וזה יהיה שיפור טוב אם ה־web layer ימשיך לגדול.
חלופה של frontend framework מלא הייתה נותנת UI עשיר יותר, אך הייתה מוסיפה build step ו־toolchain.
runtime של routes רגילים הוא O(D + J + A); refresh route מריץ scan ולכן הוא O(P + active discovery + CVE enrichment) ויכול לקחת שניות.

### `gui/main_window.py` ו־`gui/widgets/*`

`MainWindow` מרכיב UI desktop מ־summary cards, device table, details panel, vulnerabilities ו־status lists.
החלוקה ל־widgets קטנים היא שימוש ב־Component pattern: כל widget אחראי על תצוגה ספציפית ולא על כל הדשבורד.
חלופה הייתה לבנות את כל ה־UI בקובץ אחד, אבל זה היה קשה לקריאה וקשה לשינוי.
חלופה של Qt Designer `.ui` files הייתה מפרידה עיצוב מקוד, אך מוסיפה workflow נוסף ופחות נוח לפרויקט קוד-ראשון.
runtime של rendering הוא O(D + V) לפי devices/vulnerabilities; אם יהיו אלפי מכשירים, צריך virtualized table או pagination, אבל לרשת ביתית זה לא קריטי.

### `gui/styles.py`

`styles.py` מרכז QSS/theme constants עבור PySide UI.
הסיבה להפריד styles היא שלא רוצים hardcoded visual details בתוך widget logic.
חלופה של inline styling בכל widget הייתה מהירה לכתיבה אך קשה לתחזוקה ושינוי theme.
חלופה של מערכת design tokens מלאה הייתה טובה לפרויקט UI גדול, אבל מוגזמת כאן.
runtime כמעט לא רלוונטי; זה בעיקר עניין maintainability ועקביות עיצובית.

## Legacy and Compatibility Modules

### `security_monitor.py`

`security_monitor.py` הוא compatibility layer שמכיל `NetworkSecurityManager` לזיהוי L2 legacy events וגם alias ל־`FlowSecurityMonitor`.
הקובץ שומר על backward compatibility עבור קוד ישן כמו `sniffer_logic.py`.
חלופה הייתה למחוק אותו ולעבור רק ל־core החדש, אבל זה היה שובר זרימות קיימות ו־tests.
חלופה טובה לעתיד היא להעביר בהדרגה את כל L2 logic ל־`core/packet_processor.py` ולהשאיר wrapper דק בלבד.
runtime של legacy manager דומה ל־packet processor: O(1) לרוב packets, עם bounded deques שמגבילות memory.

### `sniffer_logic.py`

`sniffer_logic.py` הוא monitor legacy גדול שמחזיק state רחב: devices, DNS, bandwidth, GeoIP, active scan, suspicion scores ו־audit JSON.
הוא נראה כמו גרסה מוקדמת/עצמאית של חלקים שכיום קיימים ב־core, integration ו־GUI.
חלופה הייתה refactor מלא למודולים קטנים, וזה ארכיטקטונית עדיף, אבל דורש עבודה גדולה כי הקובץ מכיל הרבה state וקשרים פנימיים.
חלופה של השארתו כ־legacy entry בלבד היא סבירה אם המסלול החדש הוא `main.py`/`guardian_main.py`.
runtime תלוי מאוד ב־traffic וב־active scan; bounded deques ו־limits מצמצמים memory, אבל maintainability תשתפר משמעותית אם יפוצל בעתיד.

# Design Patterns Used and Why

## Layered Architecture

הפרויקט משתמש בשכבות ברורות: collection, normalization, detection, enrichment, action orchestration ו־interface.
הבחירה הזו נועדה למנוע מצב שבו UI, AI adapter, packet parsing ו־remediation logic תלויים זה בזה ישירות.
חלופה של script מונוליתי הייתה קצרה יותר בהתחלה, אבל קשה להגן עליה בבחינה וקשה להרחיב אותה בלי regression.
חלופה של microservices הייתה מבודדת עוד יותר, אך מוגזמת לפרויקט מקומי ודורשת deployment מורכב.
לכן layered architecture היא הבחירה הנכונה: היא נותנת modularity, testability ויכולת להוסיף features בלי rewrite.

## Adapter / Facade Pattern

`OpenClawAdapter`, `BackendAdapter` ו־`EndpointActionDriver` הם adapters/facades שמסתירים מורכבות מאחורי API יציב.
ה־AI לא צריך לדעת איפה נשמר JSON, איך router driver עובד, או איך endpoint agent מקבל HTTP request.
חלופה הייתה exposing ישיר של כל מודול, אך זה היה יוצר coupling ושובר safety boundaries.
חלופה של REST API לכל דבר הייתה אחידה יותר, אך מוסיפה serialization/network overhead גם כשהכול רץ באותו process.
הבחירה ב־Python adapters מקומיים טובה לפרויקט skill כי היא פשוטה, מהירה, וניתנת לבדיקה.

## Strategy / Driver Pattern

Router ו־endpoint actions ממומשים כ־drivers מאחורי `BaseActionDriver`.
זה מאפשר להוסיף Xiaomi, TP-Link או endpoint HTTP driver בלי לשנות את כל ה־ActionManager.
חלופה של if/else לפי router model הייתה קלה בהתחלה, אך גרועה להרחבה.
חלופה של plugin system מלא הייתה גמישה יותר, אך הייתה דורשת אבטחת טעינת plugins ו־packaging.
לכן Strategy/Driver pattern מתאים: הוא modular, explicit, ומספיק פשוט לפרויקט.

## Factory / Registry Pattern

`RouterDriverFactory` ו־`register_driver` מממשים registry שממפה model name למחלקת driver.
היתרון הוא שה־ActionManager לא צריך להכיר את כל המחלקות בזמן כתיבה; הוא מבקש driver לפי config.
חלופה של imports ידניים ו־switch/case הייתה פחות גמישה ודורשת שינוי מרכזי בכל router חדש.
חלופה של dynamic discovery לפי filesystem הייתה גמישה יותר, אך פחות בטוחה ופחות צפויה.
ה־registry הוא איזון טוב בין extensibility לבין שליטה מפורשת.

## Repository Pattern

`EndpointJobStore` ו־`AlertManager` מבודדים persistence מ־business workflow.
הקוד שמחליט על approval או alert confidence לא צריך לדעת איך SQLModel עובד.
חלופה הייתה לכתוב SQL ישירות ב־ActionManager או ב־Analyzer, אבל זה היה מערבב concerns.
חלופה של generic repository framework הייתה כבדה מדי.
הבחירה הנוכחית מספיק פשוטה, אך עדיין מאפשרת להחליף SQLite בעתיד.

## Command / Job Pattern

endpoint actions מיוצגים כ־jobs עם `job_type`, payload, status ו־approval status.
זה מתאים לסייבר כי פעולה מסוכנת צריכה להיות מתועדת, ממתינה לאישור, ניתנת לביצוע ונשמרת עם תוצאה.
חלופה של קריאה ישירה ל־`remediate_threat` הייתה קצרה יותר, אך לא משאירה audit trail ולא מאפשרת approval gate אמיתי.
חלופה של message queue הייתה טובה ל־scale, אך מיותרת למחשב יחיד.
לכן job pattern נכון: הוא מוסיף בטיחות, traceability ו־control.

## Policy Guard / Approval Gate

הפרויקט משתמש במדיניות שמונעת execution כאשר approval חסר או כאשר agent policy לא מאפשר destructive jobs.
זה pattern קריטי כי security automation בלי guardrails יכולה להפוך לסיכון בעצמה.
חלופה של automatic remediation הייתה “מרשימה” יותר, אבל מסוכנת ולא מתאימה לפרויקט שמופעל על מכשירים אמיתיים.
חלופה של manual-only בלי jobs הייתה בטוחה, אך לא הייתה מאפשרת orchestration אמיתי.
לכן approval gate הוא הבחירה הנכונה בין אוטומציה לבין שליטה.

## Cache-Aside Pattern

NVD, threat intel, router inventory ו־operator state משתמשים ב־cache-aside: קודם קוראים cache, ואם חסר/ישן פונים למקור.
זה מפחית תלות ברשת ומקטין latency של dashboard ו־scan cycles.
חלופה של always-fetch הייתה עדכנית יותר, אבל איטית, שבירה ותלויה בזמינות APIs חיצוניים.
חלופה של never-refresh הייתה מהירה, אבל stale ולא בטוחה לאורך זמן.
לכן cache עם TTL נותן tradeoff ברור בין freshness לבין זמינות.

## Dependency Injection

רכיבים כמו `SecurityMonitor`, `OpenClawOperator`, `EndpointActionDriver` ו־`AgentExecutor` מקבלים dependencies מבחוץ בחלק מהמקומות.
זה מאפשר tests עם fake packet source, fake action manager, fake scanner ו־temporary storage.
חלופה של יצירת dependencies בתוך כל class הייתה פשוטה יותר, אבל קשה לבדיקה וקשה להחלפה.
חלופה של DI framework מלא הייתה מוגזמת.
הבחירה ב־manual dependency injection היא פרגמטית ומתאימה לפייתון.

## Component Pattern in GUI

ה־desktop UI מחולק ל־widgets כמו `DeviceTable`, `SummaryCard`, `DeviceDetailsPanel`, `VulnerabilityPanel`.
כל component אחראי על rendering של אזור אחד, ולכן שינוי בטבלת מכשירים לא משפיע על panel של CVEs.
חלופה של UI מונוליתי הייתה מהירה להתחלה, אך קשה לתחזוקה.
חלופה של frontend SPA הייתה עשירה יותר ל־web, אך לא רלוונטית ל־PySide desktop.
החלוקה הנוכחית משפרת קריאות ויכולת שינוי בלי להכניס מערכת UI כבדה.

# Runtime Complexity and Optimization Review

## סימונים

- `P_pkt` = מספר packets שנלכדו במחזור.
- `P_l2` = מספר packets רלוונטיים ל־ARP/NDP/Wi-Fi L2.
- `P_wifi` = מספר Wi-Fi management frames רלוונטיים.
- `C_claims` = מספר IP/MAC claims שנשמרים לזיהוי conflicts.
- `D` = מספר מכשירים.
- `F` = מספר flows.
- `S` = מספר services.
- `A` = מספר alerts או alert-like events שמסוכמים.
- `E` = מספר operator events/notifications.
- `N_obs` = מספר inventory observations לפני merge.
- `Q_dns` = מספר DNS queries.
- `L_domain` = אורך דומיין ממוצע או מקסימלי.
- `T_dest` = מספר destination timestamps בחלון beaconing.
- `I_ioc` = מספר indicators ב־threat-intelligence feed.
- `R_cve` = מספר CVE records.
- `J` = מספר endpoint jobs.
- `H` = מספר hosts בסריקה אקטיבית.
- `R` = מספר router nodes.
- `T_scan` = מספר scan targets או CIDR/interface targets בסריקה אקטיבית.
- `Proc` = מספר processes ב־endpoint.
- `Conn` = מספר network connections ב־endpoint.
- `Bytes_hash` = סך bytes שנקראו לצורך hashing של executables.

## הסבר מפורט על פרמטרי זמן הריצה

### `P_pkt`

`P_pkt` מייצג את מספר ה־packets שהמערכת קולטת או מעבדת במחזור ניטור אחד.
זה הפרמטר המרכזי ביותר ב־packet capture, כי כל packet עובר parsing בסיסי ב־`PacketSniffer.extract_metadata`.
כאשר `P_pkt` גדל, זמן העבודה של sniffing ו־metadata extraction גדל לינארית: O(P_pkt).
התפקיד שלו הוא למדוד את עומס התעבורה הכללי על החיישן; אם יש הרבה traffic, גם אלגוריתם O(1) לכל packet יכול להפוך לכבד בגלל כמות האירועים.

### `P_l2`

`P_l2` מייצג packets שרלוונטיים לזיהוי שכבה 2/3, בעיקר ARP, NDP ו־Wi-Fi management frames.
לא כל packet IP רגיל רלוונטי ל־ARP spoofing או deauth detection, ולכן כדאי להפריד בין `P_pkt` הכללי לבין `P_l2`.
התפקיד שלו הוא להראות שהעלות של `PacketProcessor` תלויה רק בתעבורה הרלוונטית לזיהויי L2/L3.
אם אין הרבה ARP/NDP/Wi-Fi frames, detection זה יישאר קל גם אם יש הרבה HTTPS traffic רגיל.

### `P_wifi`

`P_wifi` הוא מספר Wi-Fi management frames רלוונטיים, במיוחד `Dot11Deauth` frames.
הוא חשוב כי Wi-Fi deauth flood detection לא תלוי בכל traffic הרשת אלא במספר מסגרות deauth שנראות לממשק.
בפועל הערך הזה יהיה משמעותי רק אם יש monitor mode או capture שמסוגל לראות management frames.
התפקיד שלו הוא למדוד את עומס זיהוי deauth; האלגוריתם עובד O(P_wifi), עם עדכון O(1) amortized לכל frame.

### `C_claims`

`C_claims` הוא מספר רשומות IP/MAC claim שהמערכת שומרת בזיכרון כדי לזהות ARP/NDP conflicts.
כל claim אומר בערך “IP מסוים נטען לאחרונה על ידי MAC מסוים בזמן מסוים”.
התפקיד שלו מופיע בעיקר ב־cleanup תקופתי: ניקוי claims ישנים עולה O(C_claims).
בדרך כלל זה לא צוואר בקבוק, כי cleanup לא קורה בכל packet אלא אחת לתקופה, אבל ברשת גדולה או noisy הוא יכול לגדול.

### `D`

`D` הוא מספר המכשירים שהמערכת מכירה או מציגה.
הוא משפיע על פעולות כמו behavior analysis, dashboard rendering, risk summary ו־OpenClaw status.
אם יש יותר מכשירים, צריך להריץ יותר בדיקות per-device ולבנות יותר device views.
התפקיד שלו הוא למדוד את גודל ה־inventory ולא את כמות התעבורה; רשת עם מעט devices והרבה traffic שונה מרשת עם הרבה devices ומעט traffic.

### `F`

`F` הוא מספר flow records שהמערכת מנתחת.
Flow הוא תיאור מנורמל של תקשורת, למשל source IP, destination IP, ports, protocol ו־DNS/service hints.
הוא משפיע על `FlowSecurityMonitor.analyze_flow`, שבו כל flow מתווסף ל־aggregation של מכשיר ומקבל service inference ו־threat intel check.
התפקיד שלו הוא למדוד עומס ברמת connection/flow ולא ברמת packet raw.

### `S`

`S` הוא מספר services שמזוהים או מוסקים עבור מכשירים, למשל `ssh`, `http`, `dns`, `smb`.
הוא חשוב כי service list משמש ל־CVE lookup, service risk, exposure summary ו־dashboard display.
כאשר `S` גדל, יש יותר terms שאפשר לשלוח ל־NVD או לבדוק מול cache.
התפקיד שלו הוא למדוד את רוחב שטח התקיפה שנמצא, לא את כמות packets.

### `A`

`A` הוא מספר alerts או alert-like events שמסוכמים.
הוא משפיע על בניית dashboard alerts, OpenClaw behavior evidence ו־operator summary.
ככל שיש יותר alerts, יש יותר serialization, filtering ו־presentation work.
התפקיד שלו הוא למדוד את כמות signals שהמערכת צריכה להציג או להסביר, לא בהכרח את כמות התקיפות בפועל.

### `E`

`E` הוא מספר operator events או notifications שנוצרים על ידי `OpenClawOperator`.
דוגמאות הן new device event, approval request event, attack signal event או action result event.
הוא משפיע על cooldown checks, summary generation ו־state persistence.
התפקיד שלו הוא למדוד את עומס שכבת orchestration, כלומר כמה דברים צריך לדווח ל־AI/user בצורה מבוקרת.

### `N_obs`

`N_obs` הוא מספר רשומות inventory או observations לפני merge.
זה כולל router clients, backend devices, active scan results ו־passive observations.
הוא הפרמטר המרכזי ב־`merge_device_inventory`, כי האלגוריתם הנוכחי מנסה למזג כל record נכנס מול records שכבר קיימים.
התפקיד שלו הוא למדוד את גודל בעיית האיחוד; לכן worst-case הוא O(N_obs²), ואפשר לשפר ל־O(N_obs) עם indexes לפי MAC/IP.

### `Q_dns`

`Q_dns` הוא מספר DNS queries שנבדקים.
הוא משפיע על DNS entropy detection ועל suspicious DNS analysis.
אם מכשיר מייצר הרבה queries, במיוחד לדומיינים שונים, העלות גדלה לפי מספר השאילתות.
התפקיד שלו הוא למדוד את עומס ניתוח DNS, בנפרד מכמות packets כללית.

### `L_domain`

`L_domain` הוא אורך הדומיין שנבדק, או אורך דומיין ממוצע/מקסימלי בקבוצת DNS queries.
חישוב Shannon entropy עובר על התווים בדומיין, ולכן העלות לכל query היא O(L_domain).
כאשר משלבים אותו עם `Q_dns`, העלות הכוללת היא O(Q_dns × L_domain).
התפקיד שלו הוא להראות שחישוב entropy תלוי לא רק בכמות הדומיינים אלא גם באורך המחרוזות.

### `T_dest`

`T_dest` הוא מספר timestamps שנשמרו עבור destination מסוים או עבור כל destinations בחלון beaconing.
הוא משפיע על חישוב intervals, average ו־standard deviation בזיהוי beaconing.
ככל שיש יותר timestamps בחלון, יש יותר חישובים כדי לבדוק מחזוריות.
התפקיד שלו הוא למדוד את כמות היסטוריית התקשורת שנבדקת עבור periodic behavior.

### `I_ioc`

`I_ioc` הוא מספר indicators שמגיעים מ־threat-intelligence feed, כמו IPs, domains או file hashes.
הוא משפיע בעיקר על זמן טעינת feed ובניית ה־set בזיכרון.
אחרי שה־set נטען, lookup בודד הוא O(1) בממוצע, ולכן `I_ioc` לא משפיע מאוד על כל בדיקה בודדת.
התפקיד שלו הוא למדוד את גודל מאגר ה־threat intelligence המקומי.

### `R_cve`

`R_cve` הוא מספר CVE records שמוחזרים מה־NVD או נקראים מה־cache עבור service מסוים.
גם כאשר יש cache hit, עדיין צריך לבנות objects או dicts מתוך הרשומות, ולכן העלות אינה O(1) מוחלטת אלא O(R_cve).
כאשר יש cache miss, העלות העיקרית היא latency של HTTP request ל־NVD.
התפקיד שלו הוא למדוד את כמות מידע החולשות שמעבדים עבור service או software term.

### `J`

`J` הוא מספר endpoint jobs במערכת.
הוא משפיע על `list_jobs`, הצגת jobs בדשבורד, pending approvals ו־OpenClaw status.
כאשר אין pagination, מעבר על jobs הוא O(J).
התפקיד שלו הוא למדוד את עומס שכבת workflow וה־audit trail, לא את עומס הרשת.

### `H`

`H` הוא מספר hosts שנבדקים בסריקה אקטיבית.
ב־`scan_service.py` יש הגבלה כדי לא לסרוק יותר מדי hosts, למשל עד 256 hosts לכל target.
הוא משפיע על ARP scan, neighbor discovery ו־service discovery.
התפקיד שלו הוא למדוד את גודל מרחב הסריקה האקטיבית; ככל ש־H גדול יותר, הסריקה איטית ורועשת יותר.

### `R`

`R` הוא מספר router nodes או router drivers שמוגדרים.
הוא משפיע על router inventory collection, במיוחד בסביבת mesh או multi-router.
אם יש כמה nodes, המערכת צריכה לבקש clients מכל אחד ולמזג את התוצאות.
התפקיד שלו הוא למדוד את רוחב שכבת router-backed inventory.

### `T_scan`

`T_scan` הוא מספר scan targets, כלומר CIDR ranges או interfaces שהמערכת החליטה לסרוק.
הוא שונה מ־`H`: target הוא טווח או ממשק, ו־`H` הוא מספר hosts בתוך target.
העלות האקטיבית נראית בערך O(T_scan × H), בנוסף לזמני network timeout.
התפקיד שלו הוא להסביר למה סריקה של כמה interfaces או CIDRs יכולה להיות יקרה גם אם כל target מוגבל בגודל.

### `Proc`

`Proc` הוא מספר processes שרצים על endpoint בזמן scan.
הוא משפיע על `EndpointScanner._scan_processes` ועל `AgentExecutor._execute_collect_processes`.
כל process נבדק, ולעיתים מחושב hash לקובץ ה־executable שלו.
התפקיד שלו הוא למדוד את עומס בדיקת endpoint process inventory.

### `Conn`

`Conn` הוא מספר network connections פעילים ב־endpoint.
הוא משפיע על `EndpointScanner._scan_network_connections` ועל `collect_connections`.
כל connection נבדק מול remote IP ואם הוא established אפשר להשוות אותו ל־threat intelligence.
התפקיד שלו הוא למדוד את עומס בדיקת תקשורת endpoint מקומית.

### `Bytes_hash`

`Bytes_hash` הוא סך bytes שנקראים מקבצי executable לצורך חישוב hash.
זה לרוב החלק היקר ביותר ב־endpoint IOC scan, כי הוא דורש file I/O ולא רק מעבר על metadata.
אם יש הרבה processes עם executables גדולים, `Bytes_hash` יכול לשלוט בזמן הריצה.
התפקיד שלו הוא למדוד את עלות בדיקת file hash; אפשר לשפר אותו עם hash cache לפי path, size ו־mtime.

## טבלת זמני ריצה מרכזיים

| רכיב | Runtime נוכחי | האם אפשר פחות | עלות שינוי |
|---|---:|---|---|
| Packet metadata extraction | O(P_pkt) | לא משמעותית, רק filter טוב יותר | נמוכה |
| Device tracking | O(P_pkt) average, merge נדיר יקר יותר | כן, בעיקר memory retention | בינונית |
| ARP/NDP/deauth detection | O(P_l2), O(1) amortized per packet/frame | כמעט לא, כבר O(1) per event | נמוכה |
| Behavior analysis | O(D + Q_dns×L_domain + T_dest) | כן, rolling stats/cache | בינונית |
| Inventory merge | O(N_obs²) worst-case | כן, O(N_obs) עם indexes | בינונית |
| Active discovery | O(T_scan×H) bounded + network wait | חלקית, parallel/routing smarter | בינונית |
| Threat-intel lookup | load O(I_ioc), lookup O(1) average | לא הרבה; אולי Bloom filter לזיכרון | נמוכה/בינונית |
| NVD enrichment | cache hit O(R_cve), miss network-bound + O(R_cve) | local DB/CPE index | גבוהה |
| Endpoint scan | O(Proc + Conn + Bytes_hash) | hash cache/YARA indexing | בינונית |
| Job list/status | O(J) | pagination/indexes | נמוכה |
| OpenClaw status | O(D + A + J + E), ועוד scan אם hourly due | caching partial status | בינונית |

## Packet Processing

Packet processing כבר קרוב לאופטימלי מבחינת Big-O כי כל packet נבדק פעם אחת, כלומר O(P_pkt) למחזור.
העלות העיקרית אינה החישוב עצמו אלא I/O של capture, Scapy parsing, וכמות packets שהמערכת צריכה לראות.
אפשר לצמצם עבודה בעזרת BPF filter מדויק יותר, למשל לסנן רק `arp or ip or ip6` כפי שכבר נעשה, או להוסיף filter ייעודי ל־DNS/ARP בזמן בדיקה מסוימת.
שיפור כזה דורש עבודה נמוכה, אבל הוא מחליף coverage בביצועים: ככל שמסננים יותר, רואים פחות signals.
לכן ברירת המחדל הנוכחית עדיפה ככלי כללי, ו־filters צרים מתאימים למצבי troubleshooting.

## Device Tracking Memory

runtime של שיוך packet למכשיר הוא O(1) בממוצע, אבל memory יכול לגדול אם שומרים `tracked.packets` לאורך זמן.
אפשר להפחית memory באמצעות capped deque לכל מכשיר או שמירת summaries בלבד במקום כל packet metadata.
זה ישפר יציבות בריצה ארוכה, אך יפחית יכולת forensic ויכולת לחשב מחדש detections בדיעבד.
העבודה בינונית: צריך להגדיר retention policy, לעדכן tests, ולוודא ש־BehaviorAnalyzer לא מסתמך על היסטוריה שנמחקה.
זו אחת האופטימיזציות החשובות ביותר אם הפרויקט יהפוך ל־daemon קבוע.

## Inventory Merge

ה־inventory merge הנוכחי סורק רשומות קיימות לכל record נכנס ולכן worst-case הוא O(N_obs²).
ברשת ביתית עם עשרות מכשירים זה לא בעייתי, והיתרון הוא קוד ברור עם כללי merge שמרניים.
אפשר לשפר ל־O(N_obs) באמצעות indexes לפי `mac:{mac}` ו־`ip:{ip}`, אבל צריך לשמר לוגיקה של strong/weak sources ו־IP alias guardrails.
השינוי דורש עבודה בינונית כי צריך להיזהר לא להחזיר false merges.
לכן לא היה נכון להתחיל עם optimized union/index logic לפני שהכללים העסקיים התייצבו.

## Active Discovery

Active discovery מוגבל ל־מספר targets ו־hosts כדי לא לסרוק רשתות גדולות מדי.
העלות היא O(R×H) במקרה שבו סורקים כמה router/interface targets, כאשר `H` מוגבל בקוד ל־מספר hosts מקסימלי.
בפועל זמן הקיר נשלט על ידי timeouts ו־network latency יותר מאשר CPU.
אפשר להריץ batches במקביל או להעדיף router inventory כאשר הוא זמין, אך סריקה מקבילית עלולה להיראות אגרסיבית ולייצר רעש.
שיפור מתון יהיה adaptive scan: router inventory קודם, active scan רק עבור gaps או כאשר router חסר.
זה דורש עבודה בינונית אבל ישפר גם ביצועים וגם דיוק.

## CVE and Threat Intelligence

Threat intel lookup הוא O(1) עם set ולכן יעיל מאוד אחרי טעינת feed.
NVD lookup הוא החלק הכבד יותר כי הוא תלוי ברשת וב־API חיצוני, ולכן cache הכרחי.
אפשר לשפר דיוק וביצועים עם local CVE mirror ו־CPE matching, אך זה דורש עבודה גבוהה: schema, updates, indexing ו־normalization.
אפשרות ביניים היא לשפר את normalization של service/version ולשמור cache לפי CPE-like key.
כרגע הבחירה ב־NVD cache פשוטה נכונה כי היא מספקת ערך בלי להפוך את הפרויקט ל־vulnerability scanner מלא.
המסמך מתייחס במפורש להבדל בין cache hit לבין miss: hit עדיין עולה O(R_cve), אבל הוא נמנע מעלות הרשת.

## Endpoint Agent Execution

endpoint scan תלוי במספר processes, connections וגודל הקבצים שמחשבים להם hash.
החלק היקר ביותר הוא hashing של executables גדולים, במיוחד אם מריצים scan שוב ושוב.
אפשר להוסיף hash cache לפי path, file size ו־mtime כדי להימנע מחישוב חוזר.
זה שיפור בינוני: צריך cache invalidation נכון כדי לא לפספס קובץ שהשתנה.
השיפור כדאי אם endpoint scan הופך לפעולה תדירה, אבל פחות חשוב אם הוא approval-gated ומופעל רק בעקבות חשד.

## OpenClaw Status and Dashboard

בניית status ל־OpenClaw ולדשבורד היא O(D + A + J), ולעיתים כוללת גם agent probing.
הקוד כבר משתמש ב־cache קצר ל־agent probes ול־router inventory כדי לא לבצע network call בכל render.
אפשר לשפר עם materialized status snapshot שמתעדכן רק לאחר scan או job update.
זה דורש עבודה בינונית כי צריך לוודא שלא מציגים stale security state בלי לסמן זאת למשתמש.
הבחירה הנוכחית עדיפה לפרויקט: היא פשוטה, מציגה freshness, ומשתמשת ב־cache רק איפה שהעלות גבוהה.

# Limitations and Edge Cases

| Edge Case | איך מטופל | איפה עלול להיכשל |
|---|---|---|
| אין root/permissions ל־sniffing | GUI מחזיר שגיאה ידידותית | live capture לא יעבוד |
| encrypted traffic | מנתחים metadata בלבד | אין payload inspection |
| DoH/DoT | לא מזהים DNS query רגיל | DNS anomaly נעלם |
| switched network | רואים רק traffic נגיש לממשק | מכשירים שקטים יפספסו בלי router/active scan |
| monitor mode חסר | אין Wi-Fi management frames | deauth detection לא אמין |
| MAC randomization | הפרדה שמרנית בזהויות | אותו מכשיר יכול להופיע כחדש |
| DHCP IP reuse | IP יכול לעבור מכשיר | merge לפי IP לבד מסוכן |
| malformed packets | extractors מחזירים None/מדלגים | packet חריג יכול לא להיספר |
| router unsupported | fallback ל־mock/local scan | connected inventory פחות אמין |
| router compromised | source of truth נפגע | צריך cross-check מול active/passive |
| NVD unavailable | cache או empty results | CVE enrichment חסר |
| threat feed stale | cache נשאר | missed detections / stale alerts |
| traffic volume גבוה | queue drops | false negatives |
| agent לא מותקן | job נכשל או target לא reachable | אין endpoint visibility |
| psutil AccessDenied | מדלגים על process | endpoint scan חלקי |
| JSON cache corruption | חלקים מנסים fallback | state/caches עלולים להימחק |
| HTTP agent transport | token חשוף אם אין TLS | production דורש HTTPS/mTLS |

# Project Improvements

| Improvement | בעיה שנפתרת | איך ליישם | יתרונות | חסרונות |
|---|---|---|---|---|
| Harden endpoint agent transport | Token exposure ב־HTTP | HTTPS/mTLS, short-lived JWT, per-device token | אבטחה גבוהה משמעותית | ניהול certificates |
| Disable destructive jobs by default | סיכון למחיקה/kill לא רצויים | default false ל־destructive policy | safer-by-default | דורש config להפעלה |
| Add retention/ring buffers | זיכרון גדל ב־DeviceTracker | per-device capped deque או summaries | יציבות בעומס | פחות forensic detail |
| Improve inventory merge complexity | O(N_obs²) ברשת גדולה | hash index לפי MAC/IP או union-find | scalability | קוד מורכב יותר |
| Baseline per device | thresholds כלליים גסים | EWMA/rolling baseline לפי device type | פחות false positives | דורש training period |
| Add RA/DHCP spoof detection | כיסוי L2/L3 חסר | ניטור Router Advertisement ו־DHCP offers | כיסוי טוב יותר ל־LAN attacks | דורש parsing נוסף |
| Add DoH/DoT awareness | DNS מוצפן מסתיר queries | זיהוי known DoH endpoints ו־SNI/JA3 אם זמין | visibility טובה יותר | TLS fingerprinting מוגבל |
| Improve service fingerprinting | banner grabbing חלקי | controlled nmap-like probes או CPE mapping | CVE accuracy גבוהה יותר | יותר רעש ברשת |
| Add privacy controls | DNS/process data רגיש | redaction, retention policy, opt-in storage | מתאים לסביבה אמיתית | פחות debugging data |
| Add schema migrations | DB עתידי משתנה | Alembic או migration layer | maintainability | overhead |
| Fix API hygiene | נקודת תחזוקה ב־agent API | לוודא imports מלאים ו־lint/test gate | פחות runtime surprises | שינוי קטן בלבד |
| Add metrics/export | קשה להבין drops/errors | Prometheus-style metrics או JSON metrics | observability | עוד surface area |

# Final Justification

הבחירות המרכזיות בפרויקט הגיוניות לשלב ולמטרה שלו:

- `dict`/`set`/`deque` נבחרו כי הם מספקים ביצועים טובים, קוד קריא ותחזוקה פשוטה ברשת מקומית.
- `dataclass` מתאים למודלים פנימיים כי הוא קל ומהיר; `Pydantic` נשמר לגבולות API שבהם צריך validation חזק.
- `SQLModel/SQLite` מתאים ל־jobs ו־alerts כי נדרש persistence אמיתי, אבל לא מערכת DB כבדה.
- algorithms מבוססי heuristics נבחרו כי הם explainable: אפשר להסביר למה beaconing, DNS entropy או ARP conflict יצרו alert.
- router-priority inventory נבחר כי passive sniffing אינו מקור אמת מלא לרשימת מכשירים מחוברים.
- approval-gated remediation נבחר כי בסייבר תגובה אוטומטית עלולה לגרום נזק גדול יותר מהאיום.

חלופות כמו ML, SIEM מלא, Kafka, PostgreSQL, EDR agent מלא או DPI עמוק לא נבחרו כי הן היו מוסיפות מורכבות, תלויות בתשתית גדולה יותר, ופחות מתאימות לכלי מקומי שמטרתו להיות explainable, testable וניתן להפעלה על מחשב יחיד.

הדרך הנכונה להגן על הפרויקט בבחינה היא לומר:

זהו כלי NDR/SOAR מקומי, מודולרי ומבוקר, שמזהה signals משמעותיים ומנהל workflow בטוח, אבל אינו מחליף EDR/SIEM מסחרי ואינו טוען לוודאות כאשר יש רק metadata או heuristics.
