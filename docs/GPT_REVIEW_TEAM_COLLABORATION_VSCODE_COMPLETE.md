# LAPO — بررسی معماری همکاری تیمی و یکپارچگی با VS Code
## سند مستقل برای Cross-Review توسط Gemini

> **هدف:** ارزیابی معماری دو قابلیت آیندهٔ LAPO، تفکیک قابلیت‌های موجود از پیشنهادها، ثبت ریسک‌ها و ارائهٔ پرسش‌های قابل‌راستی‌آزمایی برای بررسی متقابل.  
> **این سند دستور پیاده‌سازی نیست.** تا زمان تصویب یک Architecture Decision Record (ADR) مشترک، پیشنهادهای آن نباید به‌عنوان تعهد قطعی محصول یا قابلیت پیاده‌سازی‌شده معرفی شوند.

---

## 0. اطلاعات سند و حدود اعتبار

| مشخصه | مقدار |
|---|---|
| عنوان | LAPO Team Collaboration & VS Code Architecture Review |
| پروژه | Local AI Project Orchestrator (LAPO) |
| Workspace بررسی‌شده | `lapo_1.6.0_final` |
| خط مبنای نسخه در زمان بررسی | `1.6.0` |
| تاریخ snapshot بررسی | `2026-12-18` |
| نوع بررسی | Static architecture/code review و پیشنهاد طراحی |
| وضعیت قابلیت‌های موضوع سند | پیشنهاد / Under Design؛ نه قابلیت تأییدشدهٔ محصول |
| مخاطب | Gemini و مالک پروژه |
| مجوز تغییر پروژه | این سند به‌تنهایی مجوز تغییر سورس، تنظیمات، README یا اجرای migration نیست |

### 0.1 محدودیت و نحوهٔ خواندن یافته‌ها

این سند snapshot معماری در تاریخ درج‌شده را توصیف می‌کند. مسیرها و رفتارهای ذکرشده باید پیش از هر تصمیم اجرایی با نسخهٔ دقیق سورس و تست‌ها تطبیق داده شوند. هرجا از عبارت‌های «ریسک»، «احتمال» یا «نیازمند بررسی» استفاده شده، آن مورد **باگ قطعی اعلام نمی‌شود**.

سه سطح ادعا از هم جدا هستند:

- **مشاهدهٔ فعلی:** قابلیتی که در فایل‌ها یا ساختار بررسی‌شده مشاهده شده است.
- **فقدان شواهد کافی:** پیاده‌سازی کامل آن قابلیت در بررسی انجام‌شده احراز نشده است؛ این عبارت لزوماً اثبات نمی‌کند هیچ نمونه‌ای از آن در پروژه وجود ندارد.
- **پیشنهاد معماری:** طرح آینده است و نباید به‌عنوان وضعیت فعلی LAPO گزارش شود.

---

# 1. خلاصهٔ اجرایی و تصمیم پیشنهادی

دو قابلیت مورد بحث ارزش محصولی بالایی دارند، اما از نظر دامنه و ریسک یکسان نیستند:

1. **LAPO Team Collaboration:** چند نفر و چند سیستم بتوانند در یک پروژه همکاری کنند، هر عضو از مدل محلی یا API خودش استفاده کند، دسترسی‌ها مستقل باشد و فعالیت‌ها در یک نمای مرکزی قابل مشاهده و حسابرسی باشند.
2. **LAPO for VS Code:** کاربر بتواند وضعیت و کنترل‌های LAPO را از داخل VS Code ببیند و استفاده کند، بدون اینکه منطق اصلی Orchestrator در افزونه دوباره پیاده‌سازی شود.

## 1.1 تصمیم پیشنهادی در یک نگاه

| موضوع | تصمیم پیشنهادی | دلیل |
|---|---|---|
| مرجع قطعی پروژه | یک LAPO Host و یک پوشهٔ اصلی Canonical روی Host | جلوگیری از چند حقیقت متفاوت دربارهٔ محتوای پروژه |
| پوشهٔ کاری اعضا | برای هر عضو/نشست یک Session Workspace ایزوله، موقت اما قابل‌بازیابی | جلوگیری از تداخل مستقیم تغییرات اعضا |
| محل Session | فضای مدیریت‌شده توسط LAPO، خارج از پوشهٔ اصلی پروژه | جلوگیری از مخلوط‌شدن فایل‌های موقت و فایل‌های قطعی |
| نمایش فعالیت | Activity Feed مشترک در Host | انتساب رویدادها به actor، device، session و revision |
| اعمال تغییرات | ابتدا در Session؛ سپس بررسی و Promotion کنترل‌شده به Canonical | جلوگیری از overwrite بی‌صدای patch قدیمی یا تأییدنشده |
| مدل هوش مصنوعی عضو | می‌تواند روی سیستم همان عضو اجرا شود | استفاده از سخت‌افزار و providerهای مستقل |
| مسیر دسترسی به فایل مرکزی | فقط از API/MCP احرازشده و مجاز Host | عدم اعطای دسترسی مستقیم فایل‌سیستمی به Agent راه‌دور |
| Folder Sync دوسویه | خارج از MVP | پیچیدگی conflict، حذف، rename، ordering و recovery |
| VS Code | Extension مستقل و سبک TypeScript روی Python Core/MCP | جلوگیری از دو نسخه‌شدن منطق orchestration و policy |
| ترتیب توسعه | سخت‌سازی امنیت و concurrency، سپس VS Code read-only و Team Observer، بعد Remote Editing کنترل‌شده | کاهش ریسک و امکان تحویل مرحله‌ای |

## 1.2 اصلاح مهم دربارهٔ مفهوم Temporary Folder

در طرح تیمی، نباید پوشهٔ موقت را مرجع قطعی پروژه در نظر گرفت. معماری پیشنهادی سه نوع فضای متفاوت دارد:

1. **Canonical Project Folder:** پوشهٔ اصلی پروژه روی سیستم Host. این تنها مرجع قطعی فایل‌های پذیرفته‌شده، وضعیت پروژه و نسخهٔ جاری است.
2. **Member Session Workspace:** پوشهٔ کاری جداگانه برای هر عضو یا نشست که توسط Host ایجاد و مدیریت می‌شود. تغییرات عضو ابتدا در این محیط ایزوله ثبت می‌شوند.
3. **Session Metadata / Recovery Store:** اطلاعات لازم برای بازیابی نشست، base revision، عملیات، diffها، وضعیت verification، approval و رویدادها.

Session Workspace «موقت» است، اما نباید به معنی پوشهٔ OS Temp باشد که سیستم‌عامل یا cleanup عمومی بتواند بدون اطلاع حذفش کند. این فضا باید در storage مدیریت‌شده توسط LAPO، با سیاست retention، recovery و cleanup صریح نگهداری شود.

**پوشهٔ اصلی Host فقط تغییرات پذیرفته‌شده را دریافت می‌کند.** کاربران دیگر می‌توانند در Activity Feed ببینند چه کسی در Session خود چه تغییری پیشنهاد یا اجرا کرده است؛ اما دیدن یک رویداد به معنی اعمال‌شدن آن تغییر روی Canonical Project Folder نیست. UI باید وضعیت‌های `Session-only / Pending / Approved / Applied / Rejected / Conflict` را از هم تفکیک کند.

## 1.3 ترتیب اولویت پیشنهادی

- ابتدا نسخهٔ 1.6.0 به‌عنوان خط مبنای قابل‌اعتماد تثبیت شود.
- ریسک‌های authorization و concurrency بررسی و با تست منفی/هم‌زمانی تعیین تکلیف شوند.
- VS Code Extension محلی و read-only می‌تواند زودتر از Team Remote Editing ارزش قابل‌استفاده ارائه کند.
- Team Hub ابتدا در حالت Remote Observer و بعد با Session Workspaceهای ایزوله توسعه یابد.
- Remote Editing تنها پس از اثبات ایزوله‌سازی، کنترل revision، recovery و approval فعال شود.
- Folder Replication دوسویه یک قابلیت اختیاری و مستقل باقی بماند.

---

# 2. پرسش محصولی و مرزبندی دامنه

## 2.1 مسئله‌ای که Team Collaboration باید حل کند

هدف فقط این نیست که چند نفر بتوانند به یک پورت یا یک MCP Server وصل شوند. محصول باید این سناریو را ایمن و قابل‌فهم پشتیبانی کند:

- یک نفر پروژه را روی سیستم خود در حالت **Host** باز می‌کند.
- افراد دیگر با LAPO نصب‌شده روی سیستم‌های خود به Host متصل می‌شوند.
- هر عضو می‌تواند مدل محلی یا API خودش را به کار بگیرد.
- درخواست‌های عضو به ابزارهای workspace از طریق اتصال امن به Host هدایت می‌شود.
- هر عضو در محدودهٔ Session Workspace خودش کار می‌کند.
- Host فعالیت‌ها، revisionها، diffها، نتایج checkها و تصمیم‌های approval را در یک نمای مرکزی ثبت می‌کند.
- تغییرات Sessionها پس از بررسی با نسخهٔ جاری Canonical، policy، conflict و verification به پوشهٔ اصلی منتقل می‌شوند.
- هویت، دستگاه، نشست و عملیات هر عضو مستقل و قابل لغو است.

این تعریف، همکاری چندمدلی و چندسیستمی را از «همگام‌سازی بی‌قیدوشرط چند پوشه» جدا می‌کند.

## 2.2 غیرهدف‌های MVP

موارد زیر نباید در نسخهٔ نخست هدف اجباری باشند:

- ساخت موتور عمومی P2P Folder Sync؛
- تضمین ویرایش هم‌زمان یک فایل توسط چند نفر بدون conflict؛
- اجرای shell یا فرمان دلخواه سیستم Host از سمت هر Agent؛
- انتقال خودکار tokenها، Vault، API Keyها یا اطلاعات محرمانهٔ محلی؛
- دسترسی مستقیم عضو به مسیرهای دلخواه Host؛
- merge خودکار هر conflict بدون مشاهده و تصمیم مسئول؛
- تبدیل VS Code Extension به یک coding agent مستقل و موازی با هستهٔ LAPO.

---

# 3. وضعیت فعلی LAPO بر اساس بررسی اولیه

## 3.1 زیرساخت‌هایی که در workspace مشاهده شدند

در بررسی اولیهٔ `lapo_1.6.0_final`، اجزای زیر به‌عنوان زیرساخت موجود مشاهده شدند:

| حوزه | شواهد / اجزای مشاهده‌شده | معنای معماری |
|---|---|---|
| MCP Workspace Registry | Registry، workspace alias، rule profile و workspace scope | پایهٔ مسیریابی چند workspace |
| هویت و Authentication | Bearer Token، principal، actor، role، expiry/revoke و workspace scope | پایهٔ احراز هویت چندهویتی |
| Credential Storage | جداسازی tokenها از provider API keyها و Vault؛ استفاده از DPAPI در Windows | حفاظت از secret ذخیره‌شده روی همان سیستم |
| Access Policies | Rule Profileهایی مانند `read_only`، `read_only_plus_checks`، `approval_first` و `workspace_full_access` | پایهٔ policyهای سطح workspace |
| Multi-Agent Review | ActivityJournal، revision/diff، ReviewRoom، FindingArbiter، Live Request Bridge و Observer Runner | پایهٔ نظارت و review چندعامل |
| UI مدیریت MCP | نمایش/مدیریت بعضی اطلاعات هویت و token | نقطهٔ شروع Team Management UI |
| File Protection | FileLockManager و قفل‌های مرتبط با حفاظت از فایل/فاز | کنترل محافظت در فرایند فعلی |

وجود این موارد یک مزیت مهم است؛ اما هیچ‌کدام به‌تنهایی اثبات نمی‌کنند که همکاری هم‌زمان چند سیستم از راه شبکه ایمن، transaction-safe و قابل‌بازیابی است.

## 3.2 قابلیت‌هایی که در بررسی اولیه آماده بودنشان احراز نشد

در ساختار و فایل‌های بررسی‌شده، شواهد کافی برای تکمیل موارد زیر پیدا نشد:

- Team Hub با چرخهٔ عمر کامل عضو، دستگاه و session؛
- Remote Workspace Adapter کامل برای وصل‌کردن Orchestrator محلی هر عضو به Session Workspace سمت Host؛
- ایجاد، جداسازی، بازیابی و پاک‌سازی Session Workspace برای هر عضو؛
- نمایش صریح تفاوت session-local changes و canonical project changes؛
- Promotion workflow برای انتقال کنترل‌شدهٔ تغییرات Session به Canonical؛
- Distributed Writer Lease یا کنترل معادل برای عملیات چندنویسنده؛
- CAS / revision precondition در تمام مسیرهای اعمال patch؛
- تضمین سازگاری و durability بین تغییر فایل، ثبت revision و journal event؛
- حضور آنلاین واقعی با heartbeat و وضعیت connected/idle/disconnected؛
- تضمین enforceشدن مجوزهای principal در همهٔ عملیات حساس؛
- VS Code Extension مستقل با manifest، Extension Host و تست‌های مخصوص؛
- قرارداد نسخه‌دار برای notification/event streaming و reconnect.

این موارد باید در cross-review با Gemini و سپس با بررسی مستقیم کد و تست تأیید شوند.

## 3.3 فایل‌ها و مسیرهای مهم برای بازبینی Gemini

مسیرهای زیر در بررسی اولیه مورد توجه بودند. Gemini باید با سورس فعلی تطبیق دهد و در صورت تغییر line number، ارجاع دقیق نسخهٔ بررسی‌شده را ارائه کند:

- `lapo/mcp/identities.py`
- `lapo/mcp/http_auth.py`
- `lapo/mcp/credentials.py`
- `lapo/mcp/policies.py`
- `lapo/mcp/registry.py`
- `lapo/mcp/service.py`
- `lapo/mcp/server.py`
- `lapo/mcp/manager.py`
- `lapo/core/file_lock_manager.py`
- `lapo/ui/mcp_settings_tab.py`
- `lapo/config.py`
- `pyproject.toml`
- `docs/multi_agent_upgrade/PROGRESS.md`
- `GEMINI DECISION.md`
- `README.md`
- `README.fa.md`

---

# 4. گزینه‌های معماری Team Collaboration

## 4.1 گزینه A — Central Host با Session Workspaceهای ایزوله (پیشنهاد اصلی)

در این مدل، یک سیستم نقش Host را دارد و مالک Canonical Project Folder است. اعضا به Host وصل می‌شوند، اما هر عضو برای انجام تغییرات یک فضای کاری جداگانه دارد.

**مزایا:**
- یک مرجع قطعی برای پروژه وجود دارد.
- تغییرات اعضا قبل از Promotion از هم جدا می‌ماند.
- فعالیت‌ها در یک journal مرکزی قابل انتساب و حسابرسی هستند.
- مدیریت دسترسی، revoke و audit از یک نقطه انجام می‌شود.
- نیازی به ساخت موتور عمومی همگام‌سازی دوسویه برای MVP نیست.
- مدل‌های محلی اعضا می‌توانند مستقل از محل اجرای Host باشند.

**هزینه‌ها و محدودیت‌ها:**
- Host یک نقطهٔ مهم عملیاتی و در MVP احتمالاً Single Point of Availability است.
- طراحی session storage و recovery ضروری است.
- ترافیک فایل/patch از شبکه عبور می‌کند.
- نیاز به کنترل revision، lease، queue و promotion وجود دارد.
- ظرفیت Host، storage و تعداد Sessionهای هم‌زمان باید مدیریت شود.

این گزینه برای محصولی که به صحت و audit اهمیت می‌دهد، مناسب‌ترین نقطهٔ شروع است.

## 4.2 گزینه B — چند کپی مستقل با Folder Sync دوسویه

در این مدل هر سیستم یک کپی کامل از پوشهٔ پروژه دارد و LAPO باید تغییرات را بین سیستم‌ها همگام کند.

چالش‌ها:
- ویرایش هم‌زمان یک فایل؛
- delete در یک نسخه و edit در نسخهٔ دیگر؛
- rename/move و تغییر directory؛
- تغییرات زنجیره‌ای در dependencyها؛
- ترتیب و تکرار eventها؛
- قطع شبکه در زمان انتقال؛
- تشخیص نسخهٔ قدیمی و جلوگیری از overwrite؛
- sync ناخواستهٔ فایل حساس، token یا دادهٔ خارج از scope؛
- تعارض بین فایل‌ها و stateهای مخصوص LAPO؛
- بازیابی پس از crash در زمان merge.

این گزینه در MVP توصیه نمی‌شود. اگر بعدها وجود کپی محلی کامل ضروری شد، ابتدا Git branch/worktree و commit/merge کنترل‌شده بررسی شود. توسعهٔ یک sync engine اختصاصی باید تصمیمی جداگانه با هزینه و تست مستقل باشد.

## 4.3 گزینه C — Remote Editing مستقیم روی Canonical

در این مدل تمام اعضا مستقیماً فایل‌های پوشهٔ اصلی Host را ویرایش می‌کنند.

این مدل از گزینهٔ A ساده‌تر به نظر می‌رسد، اما برای چند Agent یا چند کاربر ریسک بالایی دارد:
- تغییر یک عضو می‌تواند محیط کاری عضو دیگر را وسط کار تغییر دهد.
- Agent ممکن است revision متفاوتی از آنچه خوانده است را overwrite کند.
- تشخیص مالکیت تغییرات و rollback دشوارتر می‌شود.
- هر bug در authorization یا concurrency مستقیماً روی نسخهٔ اصلی اثر می‌گذارد.

**تصمیم پیشنهادی:** Remote Editing مستقیم روی Canonical در MVP غیرفعال باشد. Session Workspace باید مرز اولیهٔ تغییرات باشد.

---

# 5. معماری پیشنهادی Team Hub

## 5.1 اجزای اصلی

### A. LAPO Team Host

مسئولیت‌ها:
- نگهداری Canonical Project Folder؛
- مالکیت project state، phase state، snapshots و verification؛
- Authentication و Authorization؛
- مدیریت عضو، دستگاه، token و session؛
- ایجاد و جداسازی Session Workspaceها؛
- نگهداری Activity Journal و revision metadata؛
- queue و کنترل عملیات هم‌زمان؛
- بررسی conflict و promotion؛
- ارائهٔ Activity Feed و وضعیت مرکزی.

### B. Remote LAPO Client

روی سیستم هر عضو اجرا می‌شود.

مسئولیت‌ها:
- اتصال امن و احراز هویت به Host؛
- معرفی عضو، device و client version؛
- دریافت scope و capabilityهای مجاز؛
- اتصال Orchestrator محلی به Remote Workspace Adapter؛
- ارسال درخواست‌های file/tool از مسیر کنترل‌شده؛
- نمایش session status و رویدادهای مشترک؛
- مدیریت reconnect و نمایش وضعیت stale/offline.

Client نباید secretهای Host یا مسیر فیزیکی فایل‌های Host را دریافت کند.

### C. Local AI Runtime

مدل می‌تواند روی سیستم عضو اجرا شود، از API provider استفاده کند یا از runtime مورد پشتیبانی همان LAPO Client استفاده کند. مدل محلی «عامل تصمیم‌گیر» است، نه مرجع مجوز. حتی اگر مدل درخواست write تولید کند، Host باید مجوز و scope را مستقل بررسی کند.

### D. Session Manager

برای هر عضو/نشست:
- session ID غیرقابل‌حدس؛
- owner actor و device؛
- base revision؛
- فضای فایل ایزوله؛
- session state؛
- زمان ایجاد/آخرین فعالیت/انقضا؛
- leaseها و jobهای فعال؛
- diff و revisionهای session؛
- نتیجهٔ checkها؛
- وضعیت promotion؛
- recovery metadata.

### E. Promotion / Integration Service

مسئولیت‌ها:
- مقایسهٔ base revision نشست با revision جاری Canonical؛
- تشخیص فایل‌های متداخل و تغییرات stale؛
- اجرای policy و verification gate؛
- آماده‌سازی یک integration plan قابل‌مشاهده؛
- دریافت approval لازم؛
- اعمال تغییرات با journal و recovery؛
- ثبت canonical revision جدید؛
- انتشار event نتیجه برای همهٔ اعضا.

### F. Shared Activity Feed

نمای مرکزی باید فعالیت‌های اعضا و Agentها را با هویت و scope مشخص کند. این feed فقط یک log متنی نیست؛ باید وضعیت عملیات و ارتباط آن با revisionها را قابل‌پیگیری سازد.

## 5.2 دیاگرام سطح بالا

```mermaid
flowchart TB
    subgraph A["Member A — System A"]
        A1["Local LAPO Client"]
        A2["Local AI Model / API"]
        A3["Local VS Code (optional)"]
        A2 --> A1
        A3 --> A1
    end
    subgraph B["Member B — System B"]
        B1["Local LAPO Client"]
        B2["Local AI Model / API"]
        B3["Local VS Code (optional)"]
        B2 --> B1
        B3 --> B1
    end
    A1 -->|"Authenticated TLS / VPN"| H
    B1 -->|"Authenticated TLS / VPN"| H
    subgraph HOST["LAPO Team Host"]
        H["Team API / MCP Gateway"]
        I["Identity & Policy Engine"]
        S["Session Manager"]
        J["Shared Activity Journal"]
        F["Shared Activity Feed"]
        P["Promotion / Integration Service"]
        V["Verification & Approval Gates"]
        C["Canonical Project Folder"]
        W1["Isolated Session A"]
        W2["Isolated Session B"]
        H --> I
        H --> S
        H --> J
        S --> W1
        S --> W2
        J --> F
        W1 --> P
        W2 --> P
        P --> V
        V -->|"Approved changes only"| C
        P --> J
        C --> J
    end
```

**تفسیر:** هر عضو در Session خودش کار می‌کند. Activity Feed رویدادهای هر دو Session را نشان می‌دهد. فقط تغییراتی که از بررسی و Promotion عبور کرده‌اند در Canonical Project Folder ثبت می‌شوند.

---

# 6. چرخهٔ عمر Session و پوشهٔ کاری ایزوله

## 6.1 ساخت Session

1. عضو با identity/device معتبر authenticate می‌شود.
2. Host workspace و path scope مجاز را مشخص می‌کند.
3. عضو درخواست ایجاد Session می‌دهد.
4. Host یک base revision مشخص ثبت می‌کند.
5. Session Workspace مختص همان عضو/نشست ساخته می‌شود.
6. Session به actor، device، workspace و base revision متصل می‌شود.
7. همهٔ عملیات بعدی باید به همین session ID و authorization scope متصل باشند.

**الزام:** هیچ Session نباید بدون base revision مشخص ایجاد شود. در غیر این صورت تشخیص تغییرات stale و conflict دشوار خواهد بود.

## 6.2 محل و نوع Session Workspace

### حالت اول — Git Repository

در پروژه‌های Git، گزینهٔ ترجیحی بررسی Git worktree یا یک branch/session اختصاصی است:
- برای هر Session نام/branch مستقل مدیریت شود.
- base commit یا revision در زمان ایجاد ذخیره شود.
- Host از branchهای محافظت‌شده برای Canonical استفاده کند.
- هیچ عضو نتواند branch یا worktree متعلق به Session دیگر را تغییر دهد.
- محدودیت‌های Git worktree و branch ownership در طراحی و تست لحاظ شوند.
- عملیات merge یا cherry-pick فقط از مسیر Promotion انجام شود.

Git worktree می‌تواند از object database مشترک استفاده کند؛ بنابراین ایزوله‌سازی آن در سطح working tree و branch است، نه جداسازی کامل storage. این موضوع باید در threat model و permission model لحاظ شود.

### حالت دوم — پروژهٔ Non-Git

برای پروژه‌هایی که Git ندارند:
- Host یک snapshot پایهٔ مدیریت‌شده می‌سازد؛
- Session روی copy-on-write overlay یا کپی مدیریت‌شده کار می‌کند؛
- manifest فایل‌ها، hashها و base revision ثبت می‌شود؛
- تغییرات با manifest/diff قابل‌بازیابی استخراج می‌شوند؛
- Promotion با precondition و recovery journal انجام می‌شود.

نباید تصور شود که جایگزینی چند فایل در filesystem ذاتاً یک transaction چندفایلی اتمیک است. برای اعمال یک مجموعه تغییر باید staging، manifest، journal و recovery protocol مشخص وجود داشته باشد.

## 6.3 چرا OS Temp مناسب نیست؟

پوشه‌ای مانند `%TEMP%` یا `/tmp` ممکن است توسط cleanup سیستم یا فرایندهای دیگر پاک شود. Sessionها می‌توانند شامل کار چندساعته یا چندروزه باشند.

بنابراین:
- storage باید تحت مالکیت LAPO باشد؛
- مسیر آن خارج از Canonical Project Folder قرار گیرد؛
- برای هر workspace و Session namespace جدا داشته باشد؛
- retention و quota داشته باشد؛
- recovery پس از restart را پشتیبانی کند؛
- cleanup فقط پس از بررسی وضعیت Session و retention انجام شود؛
- حذف Session دارای تغییرات Pending نیازمند تصمیم صریح یا policy از پیش تعیین‌شده باشد.

## 6.4 مدل وضعیت Session

| وضعیت | معنی |
|---|---|
| `CREATING` | ساخت فضای کاری در جریان است |
| `ACTIVE` | عضو می‌تواند با scope مجاز کار کند |
| `IDLE` | Session فعال است اما heartbeat/عملیات جدید ندارد |
| `DISCONNECTED` | Client ارتباطش را از دست داده؛ دادهٔ Session حفظ می‌شود |
| `VALIDATING` | diff و preconditionها در حال بررسی هستند |
| `PENDING_APPROVAL` | بررسی اولیه تمام شده و تصمیم مجاز لازم است |
| `CONFLICT` | base revision با Canonical فعلی سازگار نیست |
| `PROMOTING` | اعمال تغییرات پذیرفته‌شده در حال انجام است |
| `PROMOTED` | تغییرات به Canonical منتقل و revision جدید ثبت شده است |
| `REJECTED` | درخواست ادغام رد شده است |
| `ARCHIVED` | Session بسته و برای مراجعه/بازیابی نگهداری شده است |
| `EXPIRED` | Session طبق policy منقضی شده؛ پاک‌سازی فقط طبق retention انجام می‌شود |
| `FAILED_RECOVERABLE` | عملیات شکست خورده اما داده برای بازیابی نگهداری شده است |

نام‌ها پیشنهادی‌اند؛ Gemini می‌تواند state machine مناسب‌تری پیشنهاد کند. مهم‌تر از نام‌ها، تعریف transitionهای مجاز و شرایط هر transition است.

---

# 7. روند تغییر و Promotion به پوشهٔ اصلی

## 7.1 مسیر عادی تغییرات

```mermaid
sequenceDiagram
    participant M as Member / Local AI
    participant C as Remote LAPO Client
    participant H as Team Host
    participant S as Member Session
    participant G as Policy / Verification Gates
    participant P as Promotion Service
    participant W as Canonical Workspace
    participant A as Activity Feed
    M->>C: Request work / propose changes
    C->>H: Authenticated request + session ID
    H->>G: Authenticate, authorize, validate scope
    G-->>H: Allowed / Denied
    H->>S: Read or modify isolated session
    S->>A: Record session activity
    H-->>C: Result, diff/revision
    C-->>M: Show session result
    M->>H: Request promotion
    H->>P: Submit session + base revision
    P->>W: Compare base revision with current canonical
    P->>G: Run required policy/check/approval gates
    G-->>P: Pass / Fail / Approval required
    alt All gates pass
        P->>W: Apply staged changes
        P->>A: Record canonical revision + promotion event
        P-->>H: Promotion successful
    else Conflict or gate failure
        P->>A: Record conflict/failure
        P-->>H: Keep session; do not overwrite canonical
    end
```

## 7.2 مراحل Promotion

1. **Freeze/Checkpoint:** یک snapshot از وضعیت Session ثبت شود تا diff در طول بررسی تغییر نکند.
2. **Base Check:** base revision ثبت‌شده با revision جاری Canonical مقایسه شود.
3. **Path Check:** فقط pathهای مجاز قابل Promotion باشند.
4. **Conflict Analysis:** تغییرات هم‌پوشان، حذف/rename، فایل‌های ایجادشده و dependencyهای مرتبط بررسی شوند.
5. **Policy Gate:** مجوز actor، workspace rule، path scope و operation policy اعمال شود.
6. **Verification Gate:** checkهای تعریف‌شده روی candidate اجرا شوند.
7. **Approval Gate:** در موارد لازم Owner یا Reviewer تصمیم بدهد.
8. **Prepare:** یک integration plan شامل فایل‌ها، hashهای قبل/بعد و عملیات آماده شود.
9. **Apply:** تغییرات در مسیر کنترل‌شده روی Canonical اعمال شوند.
10. **Commit/Audit:** canonical revision، event و وضعیت Promotion ثبت شوند.
11. **Notify:** Activity Feed همهٔ اعضا را از نتیجه مطلع کند.

## 7.3 قوانین اجباری Promotion

- Session قدیمی نباید بدون rebase/revalidation روی Canonical جاری نوشته شود.
- هیچ فایل خارج از allowlist یا path scope نباید وارد Promotion شود.
- فایل‌های محرمانه، tokenها، Vault و provider keyها نباید در Session replication یا Promotion عمومی قرار گیرند.
- در صورت conflict، ادغام خودکار نباید به‌صورت خاموش انجام شود.
- Promotion باید idempotent باشد؛ ارسال تکراری همان درخواست نباید تغییرات را دوباره اعمال کند.
- پس از crash، وضعیت عملیات باید از journal/manifest قابل‌تشخیص باشد.
- در صورت failure در میانهٔ apply، recovery باید بتواند وضعیت نیمه‌کاره را شناسایی و اصلاح کند.
- رویدادهای Session و Canonical باید به‌وضوح از هم متمایز باشند.

---

# 8. Activity Feed و مدل مشاهدهٔ مشترک

## 8.1 هدف Activity Feed

همهٔ اعضا باید بتوانند ببینند چه اتفاقی در پروژه می‌افتد، اما نباید همهٔ تغییرات را Canonical فرض کنند.

برای هر event حداقل این اطلاعات پیشنهاد می‌شود:

| فیلد | توضیح |
|---|---|
| `event_id` | شناسهٔ یکتای event |
| `event_seq` | ترتیب پایدار در محدودهٔ workspace |
| `timestamp_utc` | زمان ثبت سمت Host |
| `actor_id` | هویت عضو/Agent |
| `device_id` | دستگاه متصل |
| `session_id` | Session مرتبط |
| `workspace_id` | workspace هدف |
| `event_type` | نوع عملیات |
| `resource_path` | مسیر منطقی resource، در صورت مجاز بودن نمایش |
| `base_revision` | revision پایهٔ عملیات |
| `result_revision` | revision حاصل، در صورت وجود |
| `operation_status` | وضعیت عملیات |
| `correlation_id` | اتصال eventهای یک job/عملیات |
| `reason / policy_result` | نتیجه یا دلیل رد شدن، بدون افشای secret |

## 8.2 تفکیک رویدادهای Session و Canonical

**Session Activity:** فایل در Session عضو خوانده شد؛ patch در Session اعمال شد؛ diff تولید شد؛ check در Session اجرا شد؛ promotion درخواست شد؛ conflict رخ داد.

**Canonical Activity:** promotion پذیرفته شد؛ revision اصلی تغییر کرد؛ verification نهایی انجام شد؛ snapshot یا restore ثبت شد.

اگر UI تمام این رویدادها را مانند تغییر واقعی پوشهٔ اصلی نشان دهد، کاربر برداشت اشتباه خواهد داشت.

## 8.3 ترتیب و بازیابی eventها

- event sequence باید monotonic و در محدودهٔ تعریف‌شده قابل‌اعتماد باشد.
- کلاینت بعد از reconnect باید بتواند از آخرین cursor تأییدشده ادامه دهد.
- event تکراری باید با event ID قابل‌شناسایی باشد.
- قطع stream نباید موجب حذف eventهای ثبت‌شده شود.
- دریافت event نباید به معنی انجام عملیات باشد؛ operation result باید جداگانه ثبت شود.
- اگر append journal شکست بخورد، سامانه باید تصمیم روشن داشته باشد: عملیات متوقف شود یا وارد وضعیت recoverable شود. موفق اعلام‌کردن write بدون audit پایدار قابل قبول نیست.

---

# 9. هویت، نقش‌ها و مجوزها

## 9.1 تفکیک مفاهیم

این موارد نباید با هم یکی فرض شوند:
- **User / Member:** شخص یا حساب سازمانی؛
- **Device:** کامپیوتری که عضو از آن متصل شده؛
- **Client:** نصب LAPO یا VS Code Extension؛
- **Agent Identity:** هویت عامل هوش مصنوعی یا runtime؛
- **Session:** محیط کاری محدود و قابل‌بازیابی؛
- **Token/Credential:** مدرک احراز هویت؛
- **Role:** نقش کلی؛
- **Permission:** مجوز یک عملیات مشخص؛
- **Scope:** محدودیت workspace/path/resource.

برای audit باید بتوان تشخیص داد عملیات از طرف کدام عضو، کدام دستگاه و کدام Agent/Session انجام شده است.

## 9.2 نقش‌های پیشنهادی

| نقش | دسترسی پیشنهادی |
|---|---|
| Owner | مدیریت کامل Team، اعضا، policyها، workspace و تصمیم‌های نهایی |
| Admin | مدیریت اعضا و policyها در محدودهٔ واگذارشده؛ بدون امکان دورزدن محدودیت Owner |
| Collaborator | خواندن و تغییر در Sessionهای مجاز؛ Promotion تابع policy |
| Reviewer | مشاهدهٔ diff/evidence، ثبت finding و تصمیم approval در scope مربوط؛ بدون write مستقیم به Canonical |
| Read-only | مشاهدهٔ موارد مجاز؛ بدون write، delete یا اجرای check غیرمجاز |
| Verification Operator | اجرای checkهای allowlist شده؛ بدون تغییر فایل و بدون shell دلخواه |
| Agent | هویت اجرایی محدود؛ مجوزها باید از actor/member و policy مشتق شوند و به‌تنهایی اختیار مدیریتی ندهند |

یک نقش ممکن است چند permission داشته باشد، اما مجوزهای واقعی نباید فقط از نام role استنتاج شوند.

## 9.3 قاعدهٔ محاسبهٔ دسترسی

الگوی پیشنهادی:

```text
Effective Permission
    = Identity Permission
    ∩ Workspace Rule
    ∩ Path Scope
    ∩ Resource/Session Ownership
    ∩ Operation Policy
    ∩ Approval State (when required)
```

نمونه: اگر workspace rule اجازهٔ write می‌دهد ولی principal فقط مجوز read دارد، درخواست write باید در سرور رد شود. مخفی‌کردن دکمه در UI کنترل دسترسی نیست.

## 9.4 Token و نشست

- token جداگانه برای هر عضو/دستگاه یا حداقل credential قابل انتساب به هر دو؛
- expiry و rotation؛
- revoke مستقل؛
- حداقل scope لازم؛
- عدم ذخیرهٔ secret در project config یا repository؛
- عدم ثبت token در log؛
- مدیریت reconnect بدون چاپ secret؛
- رفتار مشخص برای token revoked در زمان job فعال؛
- در صورت compromise شدن device، امکان قطع همان device بدون ابطال همهٔ اعضا.

---

# 10. امنیت شبکه و مرز اعتماد

## 10.1 رمزنگاری ارتباط

«رمزنگاری سبک و اختصاصی» نباید طراحی شود. از سازوکارهای استاندارد استفاده شود:
- TLS معتبر برای اتصال شبکه؛ یا
- VPN استاندارد مانند WireGuard/Tailscale در کنار policyهای مناسب؛
- token فقط روی کانال امن منتقل شود؛
- HTTP بدون TLS فقط در محدودهٔ loopback یا محیط توسعهٔ صریحاً کنترل‌شده مجاز باشد؛
- بازکردن مستقیم پورت Host روی اینترنت عمومی بدون لایهٔ محافظ توصیه نمی‌شود.

DPAPI یا رمزنگاری Vault در حالت at-rest، جایگزین رمزنگاری network transport نیست.

در بررسی اولیه، MCP Manager برای endpoint محلی از scheme مربوط به HTTP استفاده می‌کرد. از این مشاهده نمی‌توان نتیجه گرفت تمام deploymentهای احتمالی remote ناامن‌اند؛ نتیجهٔ درست این است که باید مسیر TLS/VPN در معماری deployment صریح و قابل‌تست باشد.

## 10.2 Threat Model اولیه

| تهدید | پیامد | کنترل پیشنهادی |
|---|---|---|
| سرقت token | دسترسی غیرمجاز به workspace | token محدود، expiry، revoke، TLS، secret storage |
| عضو با role محدود اما policy وسیع | privilege escalation | authorization سمت سرور و تست منفی ماتریسی |
| Agent آلوده/Prompt Injection | درخواست عملیات خارج از قصد کاربر | tool allowlist، permission، approval و عدم shell آزاد |
| path traversal یا symlink | دسترسی خارج از workspace | path canonicalization، symlink policy و confinement تست‌شده |
| session crossover | خواندن/نوشتن Session عضو دیگر | session ownership در تمام عملیات |
| stale patch | overwrite تغییر جدید | CAS/base revision و conflict rejection |
| duplicate request | اعمال چندبارهٔ یک patch | idempotency key |
| host compromise | دسترسی گسترده به پروژه | host hardening، backup، least privilege و audit |
| event/journal loss | نبود قابلیت audit یا recovery | durable journal و failure policy |
| denial of service | از دسترس خارج‌شدن Host | rate limit، quota، timeout، job limits |
| secret exfiltration | افشای API key/token | secret exclusion، redaction و محدودیت path |
| revoked member with running job | ادامهٔ عملیات پس از revoke | cancellation/revalidation در نقاط حساس |

## 10.3 اجرای verification و فرمان‌ها

اجرای check ممکن است در عمل یک اسکریپت یا فرمان با اثر جانبی باشد. بنابراین:
- `run_checks` نباید صرفاً چون نام آن check است کم‌خطر فرض شود؛
- فرمان‌ها باید allowlist یا از verification plan کنترل‌شده بیایند؛
- working directory و environment محدود باشند؛
- زمان اجرا، منابع و خروجی محدود شوند؛
- secretها در env یا output افشا نشوند؛
- اختیار اجرای check از اختیار write جدا باشد؛
- اجرای هر check در audit به actor/session و check ID منتسب شود.

---

# 11. یافته‌های امنیتی و concurrency نیازمند راستی‌آزمایی

این بخش مهم‌ترین قسمت cross-review کد است. موارد زیر یافتهٔ قطعیِ exploit نیستند؛ فرضیه‌های فنی هستند که باید با مسیر اجرا و تست مشخص تأیید یا رد شوند.

## 11.1 احتمال عدم اعمال یکنواخت principal permissions

در بررسی اولیه:
- `McpPrincipal` دارای permissions است؛
- هویت‌هایی مانند `external_mcp_client` می‌توانند permissionهای محدود داشته باشند؛
- `McpRuleProfile.evaluate_tool_access` در `lapo/mcp/policies.py` برای observer محدودیت سخت مشاهده‌شده دارد؛
- برای سایر roleها باید بررسی شود آیا permissionهای principal در تمام ابزارهای write/patch/delete/check نیز enforce می‌شوند؛
- `LapoMcpService._check_policy` در `lapo/mcp/service.py` در مسیر بررسی‌شده تصمیم policy را از Rule Profile می‌گیرد؛
- `get_capabilities` نیز باید با authorization واقعی هم‌راستا باشد.

**ریسک مورد بررسی:** اگر workspace روی `workspace_full_access` باشد ولی principal صرفاً read permission داشته باشد، آیا درخواست write از سمت سرور همچنان رد می‌شود؟

### تست منفی ضروری

1. یک identity با role محدود و فقط read permission ایجاد شود.
2. workspace عمداً روی permissive profile قرار گیرد.
3. ابزارهای write، patch، delete و `run_checks` امتحان شوند.
4. درخواست‌ها از طریق MCP/API واقعی ارسال شوند؛ نه فقط UI.
5. نتیجه باید در لایهٔ سرور deny شود.
6. برای roleهای executor، collaborator و observer نیز ماتریس تست ساخته شود.
7. تست با permission گم‌شده، permission ناشناخته و token revoked تکرار شود.
8. `get_capabilities` با تصمیم واقعی server authorization مقایسه شود.

**معیار عبور:** هیچ ابزار/مسیر فرعی نتواند محدودیت identity permission را با workspace profile وسیع‌تر دور بزند.

## 11.2 هم‌زمانی ActivityJournal و Revision Index

در بررسی اولیه این مسیر مطرح شد:
- `registry.resolve` می‌تواند برای درخواست MCP یک `LapoMcpService` جدید بسازد؛
- مسیر سرویس ممکن است نمونهٔ جدید `ActivityJournal` ایجاد کند؛
- lock داخلی ActivityJournal ممکن است instance-local باشد.

این موضوع به‌تنهایی اثبات race یا corruption نیست. باید مشخص شود آیا underlying storage یا lock دیگری در سطح process/workspace وجود دارد یا خیر.

### تست هم‌زمانی ضروری

- چند client هم‌زمان event تولید کنند؛
- چند write/patch روی فایل‌های متفاوت و یکسان ارسال شود؛
- append journal با revision update هم‌زمان شود؛
- process در میانهٔ ثبت event متوقف و restart شود؛
- duplicate request و retry ارسال شود.

**معیار عبور:**
- event sequence تکراری یا گم‌شده نباشد؛
- revision index با فایل واقعی سازگار بماند؛
- هر write موفق، event قابل‌ردیابی داشته باشد؛
- هیچ write شکست‌خورده به‌عنوان موفق گزارش نشود؛
- recovery پس از crash وضعیت را به حالت مشخصی برگرداند.

راهکارهای قابل بررسی شامل shared workspace transaction manager، database transaction، SQLite با WAL در صورت انطباق با معماری، یا inter-process locking معتبر است. انتخاب ابزار باید بعد از سنجش الگوی نوشتن و نیازهای durability انجام شود.

## 11.3 FileLockManager در برابر Distributed Writer Lease

FileLockManager فعلی را نباید بدون تست به‌عنوان قفل همکاری چندکاربره در نظر گرفت.

باید روشن شود:
- lock دقیقاً روی چه resourceهایی اعمال می‌شود؟
- scope آن thread، process، workspace یا چند ماشین است؟
- پس از crash چگونه آزاد می‌شود؟
- آیا lock با revision/base hash همراه است؟
- آیا دو درخواست مستقل می‌توانند از مسیر متفاوت آن را دور بزنند؟
- آیا lease expiry و owner attribution وجود دارد؟

**نتیجهٔ موقت:** حفاظت از فایل‌های نهایی‌شده یا phase-level lock با distributed collaboration lease یک نیاز متفاوت است.

## 11.4 Transport و TLS

باید مسیر واقعی اتصال در deployment remote بررسی شود:
- آیا TLS خود LAPO فراهم می‌کند؟
- آیا اتصال از reverse proxy می‌گذرد؟
- آیا VPN در deployment الزام شده است؟
- آیا token پیش از authentication به‌صورت plaintext روی شبکه ارسال می‌شود؟
- آیا redirect و proxy headerها به‌درستی کنترل می‌شوند؟

صرف وجود Vault/DPAPI پاسخ این سؤال نیست.

---

# 12. کنترل هم‌زمانی و سازگاری داده

## 12.1 دو سطح متفاوت قفل

**Phase/File Protection Lock** برای محافظت از منابع مشخص در workflow فعلی است. Scope و lifecycle آن وابسته به پیاده‌سازی موجود LAPO است.

**Collaboration Writer Lease** برای جلوگیری از تداخل چند عضو/Agent است و باید مالک مشخص، محدودهٔ resource، زمان شروع و expiry، heartbeat/renewal، lease version، رفتار روشن هنگام قطع عضو و ثبت audit داشته باشد.

این دو ممکن است در بخشی از کد مشترک باشند، اما نباید بدون اثبات معادل فرض شوند.

## 12.2 Optimistic Concurrency / Compare-and-Swap

هر patch باید حداقل یکی از این preconditionهای معتبر را ارائه کند:
- base revision؛
- hash نسخهٔ مورد انتظار فایل؛
- یا شناسهٔ snapshot immutable.

اگر نسخهٔ فعلی با آن precondition برابر نباشد:
- patch رد شود؛
- canonical file تغییر نکند؛
- conflict با اطلاعات لازم ثبت شود؛
- Session برای rebase/review حفظ شود.

صرف داشتن SHA-256 در journal به معنی CAS enforcement نیست؛ باید در مسیر واقعی write بررسی شود.

## 12.3 Idempotency

برای درخواست‌هایی مانند create session، apply patch، start verification و promote:
- idempotency key یا request identity تعریف شود؛
- retry پس از timeout عملیات را دوباره اعمال نکند؛
- نتیجهٔ درخواست اصلی قابل بازیابی باشد؛
- key به actor/session/workspace محدود شود.

## 12.4 Atomicity و Recovery

برای چند فایل، عملیات filesystem لزوماً transaction چندفایلی اتمیک ایجاد نمی‌کند. طراحی باید یک پروتکل مشخص داشته باشد:
- staging area؛
- manifest تغییرات؛
- expected hashهای قبل/بعد؛
- promotion journal؛
- نقطهٔ شروع و پایان عملیات؛
- recovery decision پس از crash؛
- backup یا rollback plan؛
- وضعیت نهایی قابل‌تشخیص.

از عبارت «atomic promotion» فقط وقتی استفاده شود که semantics واقعی پیاده‌سازی و recovery اثبات شده باشد.

---

# 13. قطع اتصال، خرابی و Recovery

| سناریو | رفتار مورد انتظار |
|---|---|
| Client هنگام کار قطع شود | Session حفظ شود و `DISCONNECTED` شود؛ فایل‌ها حذف نشوند |
| Host restart شود | Sessionها و jobهای recoverable از storage/journal بازیابی شوند |
| token در حین job revoke شود | عملیات حساس در boundary بعدی authorization دوباره بررسی شود؛ رفتار cancellation تعریف شده باشد |
| patch تکراری ارسال شود | idempotency مانع اعمال چندباره شود |
| base revision قدیمی باشد | conflict ایجاد شود؛ Canonical بدون تصمیم تغییر نکند |
| check شکست بخورد | Session حفظ شود؛ Promotion متوقف یا طبق policy نیازمند override/approval شود |
| promotion وسط کار crash کند | journal مشخص کند عملیات prepared/applied/committed/failed است و recovery قابل اجرا باشد |
| disk کمبود فضا داشته باشد | ایجاد Session یا Promotion fail-safe متوقف شود؛ موفقیت کاذب ثبت نشود |
| Activity Journal در دسترس نباشد | سیاست صریح؛ ترجیحاً mutation بدون audit پایدار پذیرفته نشود |
| عضو حذف شود | token و session access لغو شود؛ دادهٔ Session طبق retention و مالکیت نگهداری شود |
| یک Session طولانی بلااستفاده بماند | ابتدا idle/archive و سپس cleanup طبق retention |

---

# 14. API و قرارداد Remote Workspace Adapter

این بخش یک **قرارداد مفهومی** است؛ نام endpointها، schemaها و transport نهایی باید پس از بررسی MCP فعلی و نظر Gemini تصویب شود.

## 14.1 قابلیت‌های مفهومی موردنیاز

| قابلیت | هدف |
|---|---|
| Authenticate / Identify | احراز هویت عضو، دستگاه و client |
| Negotiate Capabilities | اعلام نسخهٔ protocol و قابلیت‌های مشترک |
| List Accessible Workspaces | نمایش workspaceهای مجاز |
| Get Project Status | وضعیت پروژه و phaseها |
| Create / Resume Session | ایجاد یا بازیابی Session مجاز |
| Read Session Resource | خواندن path در scope Session |
| Apply Session Patch | تغییر فقط در Session با base revision |
| Get Session Diff | مشاهدهٔ تغییرات Session |
| Request Verification | اجرای check مجاز روی Session |
| Request Promotion | شروع فرایند بررسی ادغام |
| Get Promotion Status | مشاهدهٔ نتیجه و مرحلهٔ Promotion |
| Approve / Reject | تصمیم مجازکننده در approval gate |
| Subscribe Activity | دریافت eventها با cursor/reconnect |
| Heartbeat | تشخیص حضور و سلامت Client |
| Cancel Job | توقف امن job در صورت پشتیبانی |
| Revoke / Disable | لغو اعتبار دسترسی از سمت Admin/Owner |

## 14.2 فیلدهای مفهومی درخواست تغییر

```json
{
  "protocol_version": "negotiated-version",
  "request_id": "unique-request-id",
  "idempotency_key": "unique-operation-key",
  "workspace_id": "authorized-workspace",
  "session_id": "member-session",
  "actor_id": "authenticated-actor",
  "device_id": "registered-device",
  "base_revision": "expected-session-base",
  "operation": "patch",
  "resource": "scoped/relative/path",
  "payload": "operation-specific-data"
}
```

این نمونه فقط schema راهنماست؛ نباید به‌عنوان API واقعی موجود LAPO تلقی شود. در پیاده‌سازی نهایی، هویت actor باید از context احرازشدهٔ سرور استخراج شود و صرفاً به مقدار قابل جعل در body اعتماد نشود.

## 14.3 خطاهای مفهومی

Client باید بتواند حداقل این وضعیت‌ها را از هم تشخیص دهد:

- `UNAUTHENTICATED`
- `FORBIDDEN`
- `WORKSPACE_NOT_FOUND`
- `SESSION_NOT_FOUND`
- `SESSION_EXPIRED`
- `PATH_OUT_OF_SCOPE`
- `BASE_REVISION_MISMATCH`
- `LEASE_CONFLICT`
- `IDEMPOTENCY_CONFLICT`
- `APPROVAL_REQUIRED`
- `VERIFICATION_FAILED`
- `PROMOTION_CONFLICT`
- `RATE_LIMITED`
- `PROTOCOL_VERSION_UNSUPPORTED`
- `HOST_UNAVAILABLE`
- `RECOVERY_REQUIRED`

نام و شکل نهایی errorها باید با conventionهای فعلی LAPO سازگار شود.

## 14.4 Event Streaming و Reconnect

- stream باید cursor داشته باشد؛
- Client بتواند از آخرین sequence ذخیره‌شده ادامه دهد؛
- event ID برای deduplication موجود باشد؛
- heartbeat از event activity جدا باشد؛
- قطع stream به معنی پایان Session نیست؛
- وضعیت `stale` باید در UI قابل‌مشاهده باشد؛
- protocol version و capability negotiation باید شفاف باشند.

---

# 15. Team Management UI

پنل Team Management در Host باید حداقل این گروه‌ها را پوشش دهد.

## 15.1 Members & Devices

- نام نمایشی؛ actor ID؛ device ID و client version؛ role و permissionهای مؤثر؛ workspace/path scope؛ زمان آخرین فعالیت؛ وضعیت Connected / Idle / Disconnected؛ token status، expiry و revoke؛ Sessionهای فعال؛ jobهای در جریان.

## 15.2 Sessions

- عضو و دستگاه مالک؛ زمان ایجاد؛ base revision؛ وضعیت Session؛ حجم storage؛ فایل‌های تغییرکرده؛ diff summary؛ verification status؛ conflict state؛ promotion status؛ گزینه‌های resume/archive/close طبق policy.

## 15.3 Activity

- فیلتر بر اساس actor، device، session، فایل و operation؛ تفکیک Session Activity و Canonical Activity؛ نمایش نتیجهٔ policy؛ correlation بین request، verification و promotion؛ امکان مشاهدهٔ diff بدون افشای secretها؛ نمایش صریح زمان آخرین sync/heartbeat.

---

# 16. پیشنهاد دوم: VS Code Integration

## 16.1 تصمیم معماری

پیشنهاد اصلی، ساخت یک **VS Code Extension مستقل با TypeScript** است که به Python Core و قرارداد MCP/CLI موجود متصل شود.

Extension باید thin client باشد:
- UI و command registration؛
- اتصال و capability negotiation؛
- نگهداری credential از طریق SecretStorage؛
- نمایش status، phase، locks و Activity؛
- درخواست عملیات مجاز؛
- نمایش policy denial و نتیجهٔ verification.

Extension نباید منطق اصلی Phase/Workflow Orchestration، FileLockManager، Verification Manager، Backup/Snapshot/Restore، Activity/Revision Journal، ReviewRoom و Arbiter، Authorization و policy decisions را دوباره پیاده‌سازی کند.

**Python Core مرجع رفتار و policy باقی می‌ماند.**

## 16.2 تمایز دو سناریو

1. **VS Code به LAPO محلی:** توسعه‌دهنده در VS Code روی سیستم خودش با LAPO محلی کار می‌کند.
2. **VS Code به LAPO Team Host:** پس از آماده‌شدن Team Hub، عضو می‌تواند وضعیت و Session راه‌دور مجاز خود را مشاهده کند.

سناریوی دوم نباید پیش‌نیاز MVP افزونه باشد. افزونهٔ اولیه بهتر است روی اتصال محلی و read-only تثبیت شود.

## 16.3 قابلیت‌های MVP — Read-only

- LAPO Activity Bar / Side Panel؛
- اتصال، Disconnect و Refresh؛
- وضعیت اتصال و نسخهٔ protocol؛
- workspace فعال؛
- phase plan و active phase؛
- وضعیت verification؛
- فهرست lockها؛
- Activity Feed؛
- revisionها و diffهای قابل‌مشاهده؛
- نمایش خطاهای policy و اتصال؛
- لینک/دستور بازکردن جزئیات در UI اصلی LAPO در صورت نیاز.

این MVP برای اثبات ارزش UX و صحت contract مناسب است، بدون اینکه در ابتدا عملیات destructive اضافه کند.

## 16.4 مرحلهٔ دوم — Review و Controls

پس از تثبیت MVP:
- Review Board؛
- findingها و evidence؛
- Approve/Reject برای موارد پشتیبانی‌شده؛
- Phase Gate approval؛
- اجرای checkهای allowlist و مجاز؛
- snapshot list؛
- rollback/restore preview؛
- تأیید صریح قبل از restore، delete، unlock یا writeهای حساس.

## 16.5 مرحلهٔ سوم — Team View

پس از آماده‌شدن Team Hub:
- فهرست اعضا و وضعیت اتصال؛
- Sessionهای فعال؛
- مالک/دارندهٔ lease؛
- diffهای Session؛
- conflictها؛
- promotion approvals؛
- فعالیت چند Agent؛
- اعلان eventها بدون نیاز به refresh دستی.

## 16.6 ساختار پیشنهادی Extension

پوشهٔ مستقل مانند `vscode-extension/`:

```text
vscode-extension/
├── package.json
├── tsconfig.json
├── src/
│   ├── extension.ts
│   ├── commands/
│   ├── connection/
│   │   ├── mcpClient.ts
│   │   ├── capabilityNegotiation.ts
│   │   └── reconnect.ts
│   ├── security/
│   │   └── secretStorage.ts
│   ├── providers/
│   │   ├── phaseTreeProvider.ts
│   │   ├── lockTreeProvider.ts
│   │   └── reviewTreeProvider.ts
│   ├── views/
│   └── models/
├── test/
│   ├── unit/
│   └── integration/
└── README.md
```

این ساختار صرفاً نقطهٔ شروع است. قبل از ایجاد آن باید بررسی شود آیا بخشی از اتصال یا UI در repository قبلاً وجود دارد یا خیر.

## 16.7 امنیت Extension

- credential در VS Code SecretStorage نگهداری شود؛
- token در `settings.json`، workspace file، log یا telemetry ذخیره نشود؛
- در Workspace Trust محدودیت‌های لازم اعمال شود؛
- Extension به‌صورت پیش‌فرض shell دلخواه اجرا نکند؛
- هر عملیات حساس در Python Core دوباره authorization شود؛
- UI صرفاً reflection تصمیم سرور باشد، نه منبع مجوز؛
- remote connection از TLS/VPN استفاده کند؛
- logها redact شوند؛
- خطای نسخهٔ protocol به‌صورت روشن نشان داده شود.

## 16.8 MCP Contract موردنیاز

Gemini باید بررسی کند آیا قرارداد MCP فعلی برای موارد زیر کافی است:
- status/phase/lock retrieval؛
- Activity event streaming یا polling قابل‌بازیابی؛
- diff/revision retrieval؛
- approval action؛
- notification و reconnect؛
- capability negotiation؛
- error semantics؛
- protocol versioning.

هر تغییر باید تا حد امکان additive و backward-compatible باشد. اگر نسخه‌بندی لازم است، سیاست compatibility بین Python Core و Extension باید قبل از انتشار مشخص شود.

---

# 17. جایگاه LAPO در کنار Cline و سایر Coding Agentها

هدف نباید ساخت نسخهٔ دیگری از یک coding agent عمومی باشد.

جایگاه پیشنهادی LAPO:
- کنترل workflow و phase؛
- حفاظت از فایل و scope؛
- verification و gate؛
- snapshot/restore و rollback governance؛
- multi-agent review و arbitration؛
- audit و attribution؛
- کنترل مجوز و عملیات.

یک Agent داخل IDE می‌تواند وظیفهٔ تولید/ویرایش کد را انجام دهد؛ LAPO می‌تواند چارچوب اجرای قابل‌کنترل، بررسی و پذیرش تغییرات را فراهم کند.

**ادعای «LAPO بهتر از Cline است» بدون benchmark هم‌شرایط و تکرارپذیر توصیه نمی‌شود.** این‌ها ممکن است در یک workflow کنار هم کار کنند و الزاماً رقیب مستقیم در یک لایه نباشند.

برای مقایسهٔ معتبر باید وظیفه، مدل، سخت‌افزار، prompt، ابزارهای در دسترس، زمان، هزینه، تعداد مداخلهٔ انسانی و معیار موفقیت یکسان باشد.

---

# 18. نقشهٔ راه پیشنهادی

این roadmap پیشنهاد است، نه commitment نسخه‌ای.

## Phase 0 — Architecture & Security Audit

**هدف:** قبل از افزودن سطح دسترسی راه‌دور، مرزهای امنیتی فعلی قطعی شوند.

خروجی‌ها: authorization matrix؛ تست منفی identity permissions؛ concurrency stress test؛ مستند transport/TLS؛ threat model؛ تعریف canonical workspace و session storage؛ مشخص‌شدن semantics مربوط به journal/revision.

**Gate:** هیچ مسیر write/check خارج از مجوز identity از سمت سرور قابل استفاده نباشد و نتایج تست concurrency قابل اتکا باشند.

## Phase 1 — Contract & Event Reliability

**هدف:** تثبیت قرارداد قابل استفاده برای Clientها.

خروجی‌ها: protocol version/capability negotiation؛ request ID و idempotency؛ event cursor و reconnect؛ error model؛ durable event/revision behavior؛ مستند API و تست compatibility.

**Gate:** Client بتواند disconnect/reconnect کند و status/eventها را بدون گم‌شدن یا تکرار اثرگذار بازیابی کند.

## Phase 2 — VS Code Local Read-only MVP

**هدف:** ایجاد ارزش سریع در IDE با ریسک محدود.

خروجی‌ها: Extension skeleton؛ اتصال به LAPO محلی؛ phase/status/locks/activity؛ error handling و SecretStorage؛ تست unit و Extension Host.

**Gate:** تمام داده‌ها از LAPO واقعی خوانده شوند و Extension policy مستقل یا متناقض نسازد.

## Phase 3 — Team Hub Remote Observer

**هدف:** اتصال چند سیستم بدون اجازهٔ Remote Write.

خروجی‌ها: Host mode؛ member/device identity؛ token scope و revoke؛ secure transport؛ shared Activity Feed؛ مشاهدهٔ status و review؛ heartbeat و حضور.

**Gate:** چند Client مستقل فقط اطلاعات مجاز را ببینند؛ revoke و audit اثبات شود.

## Phase 4 — Isolated Session Workspace

**هدف:** ایجاد فضای کاری جدا برای هر عضو.

خروجی‌ها: Session Manager؛ base revision؛ Git worktree یا overlay/snapshot؛ Session ownership؛ recovery و cleanup policy؛ diff و session activity.

**Gate:** تست جداسازی دو Session؛ عدم دسترسی به Session دیگر؛ بازیابی پس از قطع اتصال و restart.

## Phase 5 — Controlled Remote Editing & Promotion

**هدف:** انتقال امن تغییرات Session به Canonical.

خروجی‌ها: remote workspace adapter؛ CAS و writer lease؛ promotion plan؛ conflict detection؛ verification/approval gate؛ idempotency و recovery journal؛ rollback/recovery validation.

**Gate:** هیچ stale patch، duplicate request یا conflict حل‌نشده نتواند Canonical را بی‌صدا تغییر دهد.

## Phase 6 — Team Management & VS Code Team View

**هدف:** مدیریت کامل‌تر تیم و مشاهدهٔ همکاری در IDE.

خروجی‌ها: member/device/session management؛ invite/revoke/disable؛ role و permission editor؛ Team activity و conflict UI؛ VS Code Team panels.

**Gate:** تمام عملیات مدیریتی audit و permission مناسب داشته باشند.

## Phase 7 — Optional Replication

**هدف:** فقط در صورت اثبات نیاز، کپی محلی و synchronization مدیریت‌شده بررسی شود.

گزینه‌ها: Git branch/worktree؛ controlled pull/push؛ snapshot transfer؛ conflict-aware replication.

**Gate:** مدل recovery، حذف، rename، conflict و secret exclusion قبل از عرضه اثبات شده باشد.

---

# 19. معیارهای پذیرش (Acceptance Criteria)

## 19.1 Security & Identity

- [ ] هر عضو identity مستقل و قابل انتساب داشته باشد.
- [ ] هر device/session قابل‌شناسایی و قابل لغو باشد.
- [ ] مجوزهای principal در سمت سرور و روی تمام operationها enforce شوند.
- [ ] workspace rule نتواند مجوز محدودتر identity را گسترش دهد.
- [ ] path scope و session ownership در تمام read/writeها کنترل شوند.
- [ ] token در شبکهٔ plaintext منتقل نشود.
- [ ] token در log/config/repository افشا نشود.
- [ ] revoke روی درخواست‌های جدید فوراً مؤثر باشد.
- [ ] تکلیف jobهای در حال اجرا پس از revoke تعریف و تست شده باشد.
- [ ] verification commandها allowlist و scope داشته باشند.

## 19.2 Session Isolation

- [ ] دو عضو بتوانند دو Session مجزا داشته باشند.
- [ ] هر Session base revision مشخص داشته باشد.
- [ ] عضو نتواند Session دیگر را بخواند یا تغییر دهد، مگر با مجوز روشن.
- [ ] Session changeها Canonical را مستقیم تغییر ندهند.
- [ ] storage خارج از پوشهٔ Canonical و تحت مدیریت LAPO باشد.
- [ ] Session پس از disconnect و host restart قابل بازیابی باشد.
- [ ] cleanup، retention و archive سیاست مشخص داشته باشند.

## 19.3 Concurrency & Promotion

- [ ] stale base revision باعث conflict شود.
- [ ] patch دارای expected revision/hash باشد.
- [ ] duplicate request دوباره اعمال نشود.
- [ ] journal و revision index در stress test سالم بمانند.
- [ ] دو promotion هم‌زمان نتوانند تغییر یکدیگر را overwrite کنند.
- [ ] promotion manifest و recovery state داشته باشد.
- [ ] failure وسط promotion قابل بازیابی باشد.
- [ ] فایل خارج از scope وارد promotion نشود.
- [ ] change بدون verification/approval لازم به Canonical نرود.
- [ ] Session و Canonical Activity در UI جدا باشند.

## 19.4 Activity & Audit

- [ ] هر event به actor/device/session منتسب باشد.
- [ ] event sequence پایدار باشد.
- [ ] Client بتواند از cursor قبلی reconnect کند.
- [ ] event تکراری تشخیص داده شود.
- [ ] شکست journal در mutation رفتار fail-safe مشخص داشته باشد.
- [ ] secretها و داده‌های حساس در event payload redacted شوند.

## 19.5 VS Code

- [ ] Extension به LAPO محلی وصل و reconnect شود.
- [ ] capability/protocol compatibility بررسی شود.
- [ ] phase/status/locks/activity از دادهٔ واقعی Core نمایش داده شوند.
- [ ] SecretStorage استفاده شود.
- [ ] server-side authorization مستقل از UI باشد.
- [ ] عملیات destructive تأیید صریح و preview داشته باشند.
- [ ] حداقل روی Windows و یک محیط پشتیبانی‌شدهٔ دیگر تست شود.
- [ ] نسخهٔ ناسازگار Core/Extension خطای روشن نشان دهد.
- [ ] Extension بدون نیاز به بازنویسی منطق Python قابل ارتقا باشد.

---

# 20. برنامهٔ تست پیشنهادی

| ID | حوزه | سناریو | نتیجهٔ مورد انتظار |
|---|---|---|---|
| SEC-01 | Identity | read-only با workspace_full_access درخواست write دهد | server deny |
| SEC-02 | Identity | token revoked درخواست جدید بفرستد | server deny |
| SEC-03 | Identity | actor مجاز ولی path خارج از scope را بخواند | server deny |
| SEC-04 | Identity | Agent بدون permission مدیریتی invite/revoke بزند | server deny |
| SEC-05 | Transport | اتصال remote بدون TLS/VPN معتبر برقرار شود | طبق deployment policy رد شود |
| SES-01 | Session | دو عضو Session هم‌زمان بسازند | دو فضای مستقل |
| SES-02 | Session | عضو A به session ID عضو B دسترسی بخواهد | server deny |
| SES-03 | Session | Client هنگام write قطع شود | Session recoverable |
| SES-04 | Session | Host restart شود | metadata و فایل Session بازیابی شود |
| CON-01 | Revision | patch با base revision قدیمی ارسال شود | conflict؛ Canonical بدون تغییر |
| CON-02 | Concurrency | دو patch هم‌زمان روی یک فایل ارسال شود | بدون lost update |
| CON-03 | Journal | چندین درخواست هم‌زمان event ایجاد کنند | event sequence و content سالم |
| CON-04 | Idempotency | یک promotion request چند بار retry شود | فقط یک اثر نهایی |
| PRO-01 | Promotion | session بدون approval لازم promote شود | رد شود |
| PRO-02 | Promotion | بخشی از promotion قبل از crash اعمال شود | recovery state قابل‌تشخیص |
| PRO-03 | Promotion | path خارج از allowlist در diff باشد | عملیات متوقف/رد شود |
| PRO-04 | Promotion | verification fail شود | policy تعیین‌کننده؛ canonical تغییر نکند |
| ACT-01 | Activity | client بعد از disconnect از cursor قبلی reconnect کند | eventهای ازدست‌نرفته دریافت شوند |
| ACT-02 | Activity | event تکراری برسد | duplicate بی‌اثر تشخیص داده شود |
| IDE-01 | VS Code | Core unavailable شود | خطای connection state روشن |
| IDE-02 | VS Code | Extension با protocol ناسازگار وصل شود | خطای compatibility روشن |
| IDE-03 | VS Code | token از log/settings جست‌وجو شود | secret یافت نشود |
| IDE-04 | VS Code | کاربر دکمهٔ write را ندارد اما API را مستقیم صدا می‌زند | server authorization همچنان اعمال شود |

برای هر تست، fixture، نسخهٔ کد، command، output و نتیجهٔ واقعی باید در گزارش ثبت شود. صرف نوشتن نام تست یا اعلام «passed» بدون log قابل‌ردیابی کافی نیست.

---

# 21. ریسک‌ها و تصمیم‌های باز

| ID | پرسش/ریسک | اهمیت | تصمیم موردنیاز |
|---|---|---|---|
| R-01 | آیا principal permissions در همهٔ عملیات حساس enforce می‌شود؟ | Critical | تست منفی و اصلاح در صورت شکست |
| R-02 | آیا Journal/Revision در چند درخواست هم‌زمان پایدار است؟ | Critical | concurrency test و انتخاب storage/lock |
| R-03 | Sessionها با Git worktree ساخته شوند یا snapshot/overlay؟ | High | تصمیم بر اساس Git/non-Git و recovery |
| R-04 | Promotion در repoهای non-Git چگونه transaction/recovery می‌شود؟ | Critical | manifest/journal/recovery design |
| R-05 | Host در دسترس نبودن چه رفتاری دارد؟ | High | availability و offline policy |
| R-06 | مسئول approval برای هر نوع promotion کیست؟ | High | role/policy matrix |
| R-07 | آیا هر عضو می‌تواند چند device داشته باشد؟ | Medium | identity/device lifecycle |
| R-08 | heartbeat و حضور با چه cadence و timeout تعریف می‌شود؟ | Medium | presence protocol |
| R-09 | event retention و session retention چقدر است؟ | Medium | data lifecycle policy |
| R-10 | مدل محلی عضو چه داده‌ای را می‌تواند از Host دریافت کند؟ | High | data access and confidentiality |
| R-11 | آیا MCP فعلی event streaming/reconnect را پوشش می‌دهد؟ | High | contract gap analysis |
| R-12 | VS Code Extension از چه نوع transport پشتیبانی کند؟ | Medium | local/remote connection design |
| R-13 | کدام قابلیت‌ها باید در 1.6.x باشند و کدام برای نسخه‌های بعد؟ | High | release roadmap |
| R-14 | چند Session/Client هم‌زمان در مقیاس هدف باید پشتیبانی شوند؟ | Medium | capacity and load test |
| R-15 | آیا Folder Replication واقعاً نیاز محصول است؟ | High | تصمیم پس از تجربهٔ Hub + Session |

---

# 22. نکته‌های مستنداتی از بررسی اولیهٔ 1.6.0

در بررسی اولیهٔ اسناد، دو مورد نیازمند تطبیق مطرح شد:

1. `docs/multi_agent_upgrade/PROGRESS.md` با تاریخ به‌روزرسانی `2026-12-17`، Phase 6 را `COMPLETED — VERIFIED` گزارش می‌کرد و نتایج تستی از جمله `367 passed / 8 skipped` در suite اصلی و `16 passed / 8 skipped` در MCP regression ذکر شده بود.
2. در `GEMINI DECISION.md` با تاریخ `2026-12-16` وضعیت Phase 6 هنوز `Implementation Complete — Verification Pending` بود.

از آنجا که این بررسی اجرایی نبود، این اعداد در این سند **نتیجهٔ بازاجرای مستقل GPT نیستند**؛ صرفاً آنچه در اسناد پروژه گزارش شده بود را بازتاب می‌دهند. مرجع نهایی باید با log واقعی تست و توافق تیمی هماهنگ شود.

همچنین در بررسی اولیه، `pyproject.toml` نسخهٔ `1.6.0` نشان می‌داد، درحالی‌که badge/metadata بالای README به release قدیمی‌تر اشاره داشت. این مورد باید پیش از انتشار مجدد بررسی شود؛ ممکن است بعداً اصلاح شده باشد.

---

# 23. پرسش‌های رسمی برای Cross-Review توسط Gemini

از Gemini درخواست می‌شود هر مورد را با یکی از وضعیت‌های زیر پاسخ دهد:

- **AGREE:** با استدلال و شواهد موافق است.
- **DISAGREE:** با استدلال و شواهد مخالف است.
- **NEEDS EVIDENCE:** برای تصمیم قطعی، کد/تست/اطلاعات بیشتری لازم است.
- **PARTIALLY AGREE:** اصل پیشنهاد درست است اما اصلاح مشخصی نیاز دارد.

برای هر نظر فنی، مسیر فایل، symbol یا function، محدودهٔ line در نسخهٔ بررسی‌شده، و تست پیشنهادی ارائه شود. اگر یافتهٔ این سند نادرست است، صریحاً رد و دلیل آن توضیح داده شود.

## 23.1 پرسش‌های معماری Team

1. آیا Central Host به همراه Session Workspace جداگانه برای هر عضو، بهترین MVP است؟
2. آیا Canonical Project Folder باید تنها مرجع قطعی فایل‌های پذیرفته‌شده باشد؟
3. آیا مدل Session Workspace بهتر است Git worktree/branch باشد، یا snapshot/overlay؟ برای repoهای non-Git چه پیشنهاد می‌دهی؟
4. آیا مسیر promotion پیشنهادی، شامل base revision، conflict detection، verification و approval، برای حفظ صحت کافی است؟
5. چه چیزی باید در Session metadata ذخیره شود تا recovery پس از disconnect یا crash ممکن باشد؟
6. آیا نمایش مشترک Activity Feed با تفکیک Session Activity از Canonical Activity از نظر UX و audit کافی است؟
7. در MVP کدام featureهای تیمی باید read-only بمانند؟

## 23.2 پرسش‌های امنیتی و مجوز

8. آیا `McpPrincipal.permissions` در مسیر واقعی تمام write/patch/delete/check operationها enforce می‌شود؟
9. سناریوی identity محدود + `workspace_full_access` را با تست منفی بررسی کن؛ آیا امکان privilege expansion وجود دارد؟
10. آیا identity، user، device، client و Agent باید در مدل داده جدا باشند؟ چه mappingی پیشنهاد می‌دهی؟
11. برای `run_checks` و عملیات دارای اثر جانبی، چه sandbox/allowlist/approval لازم است؟
12. آیا TLS/VPN در deployment remote فعلی به‌صورت صریح و قابل‌تست تأمین می‌شود؟
13. چه حمله‌هایی از طریق path traversal، symlink، session ID guessing، token replay و event injection باید پوشش داده شوند؟

## 23.3 پرسش‌های concurrency و storage

14. آیا lifecycle فعلی `LapoMcpService` و `ActivityJournal` می‌تواند در درخواست‌های هم‌زمان race ایجاد کند؟
15. چه تستی برای اثبات یا رد race کافی است؟
16. FileLockManager فعلی دقیقاً چه تضمینی ارائه می‌دهد و چه چیزی را پوشش نمی‌دهد؟
17. چه مدل CAS، lease، idempotency و transaction برای Host کافی است؟
18. برای Promotion چندفایلی چه recovery protocolی پیشنهاد می‌کنی؟
19. در صورت شکست journal write، mutation باید fail closed شود یا مسیر recoverable دیگری مناسب‌تر است؟

## 23.4 پرسش‌های VS Code

20. آیا ساخت Extension مستقل TypeScript به‌عنوان thin client بهترین معماری است؟
21. آیا MCP contract فعلی برای VS Code MVP کفایت می‌کند؟
22. چه قابلیت‌هایی برای status, phase, lock, activity, diff و approval نیازمند contract extension هستند؟
23. چه notification/reconnect/cursor semantics باید اضافه شوند؟
24. چه بخش‌هایی باید در Extension UI باشند و چه بخش‌هایی بهتر است در UI اصلی LAPO باقی بمانند؟
25. چگونه compatibility بین نسخهٔ Python Core و VS Code Extension مدیریت شود؟

## 23.5 پرسش‌های محصول و اولویت

26. آیا VS Code Local Read-only MVP باید پیش از Team Hub اجرا شود؟
27. آیا Team Hub باید قبل از Remote Editing در یک نسخهٔ مستقل read-only عرضه شود؟
28. آیا Folder Replication در roadmap واقعاً ارزش هزینهٔ اضافی را دارد؟
29. کدام بخش‌ها می‌توانند مستقل release شوند و کدام dependency سخت دارند؟
30. مهم‌ترین ریسک معماری که در این سند جا افتاده چیست؟

---

# 24. قالب پاسخ مورد انتظار از Gemini

لطفاً پاسخ Gemini فقط یک موافقت کلی نباشد. برای هر مورد از این قالب استفاده شود:

```text
ID: T-01
Status: AGREE / DISAGREE / NEEDS EVIDENCE / PARTIALLY AGREE

Finding:
شرح دقیق نظر.

Evidence:
- File:
- Symbol / Function:
- Lines or code path:
- Version / commit inspected:

Reasoning:
چرا این نتیجه به دست آمده است؟

Test:
- Test name:
- Preconditions:
- Action:
- Expected result:
- Actual result (if executed):

Recommendation:
پیشنهاد اصلاح یا تصمیم معماری.

Implementation impact:
None / Documentation / Tests / Core API / UI / Storage / Security
```

برای موضوعاتی که امکان تست فوری ندارند، `Actual result` را خالی بگذارد و آن را به‌عنوان test اجراشده گزارش نکند.

در انتها Gemini باید سه خروجی خلاصه ارائه کند:

1. **Agreed Decisions:** تصمیم‌هایی که هر دو بررسی روی آن‌ها توافق دارند.
2. **Open Disagreements:** اختلاف‌های واقعی همراه با دلیل و گزینه‌های جایگزین.
3. **Required Evidence Before Implementation:** تست‌ها یا بررسی‌هایی که پیش از هر کدنویسی باید تکمیل شوند.

---

# 25. دستور کار و محدودیت درخواست از Gemini

در این مرحله از Gemini **درخواست پیاده‌سازی، patch، تغییر README، تغییر config یا اصلاح مستقیم فایل‌های پروژه نمی‌شود**.

درخواست فعلی فقط این است:

1. سند را مستقل و انتقادی بررسی کند.
2. یافته‌ها را با سورس و ساختار فعلی workspace تطبیق دهد.
3. موارد نادرست، مبهم، ناقص یا پرریسک را مشخص کند.
4. تست‌های لازم را پیشنهاد کند؛ اجرای تست فقط در صورت اجازهٔ صریح و در محیط کنترل‌شده انجام شود.
5. طرح جایگزین را در صورت بهتر بودن ارائه کند.
6. پاسخ را با قالب بخش 24 آماده کند.

**Gemini نباید صرفاً برای تأیید نظر GPT تلاش کند.** هدف، یافتن خطای تحلیل، اختلاف معماری و ریسک پنهان پیش از شروع پیاده‌سازی است.

---

# 26. جمع‌بندی نهایی پیشنهادی GPT

پیشنهاد اصلی این است که LAPO به‌جای شروع با چند پوشهٔ مستقل و Folder Sync دوسویه، یک معماری همکاری متمرکز و قابل‌حسابرسی داشته باشد:

- یک Host و یک Canonical Project Folder؛
- یک Session Workspace ایزوله و قابل‌بازیابی برای هر عضو؛
- مدل محلی یا API مستقل روی سیستم هر عضو؛
- Remote Workspace Adapter برای هدایت درخواست‌ها از مسیر احرازشده؛
- Activity Feed مشترک با انتساب دقیق actor/device/session؛
- base revision، CAS، lease و conflict detection؛
- Verification و Approval پیش از Promotion؛
- انتقال فقط تغییرات پذیرفته‌شده به پوشهٔ اصلی.

در کنار آن، VS Code Extension به‌صورت thin client روی Python Core و MCP توسعه یابد؛ ابتدا read-only و سپس کنترل‌های Review/Approval و در آینده Team View.

**سه مانع اصلی پیش از Remote Write:**

1. اثبات enforceشدن مجوزهای هویتی در تمام عملیات؛
2. اثبات سلامت Journal/Revision در شرایط هم‌زمانی و crash؛
3. طراحی و تست Session Isolation و Promotion/Recovery.

تا زمانی که این موارد اثبات نشده‌اند، Remote Write نباید به‌عنوان قابلیت آمادهٔ استفاده عرضه شود.

پس از دریافت Cross-Review Gemini، باید یک سند تصمیم مشترک تهیه شود:

`LAPO_TEAM_VSCODE_ARCHITECTURE_DECISION.md`

آن سند باید فقط موارد توافق‌شده را به Design Decision تبدیل کند و شامل موارد زیر باشد:
- تصمیم‌های مصوب؛
- تصمیم‌های ردشده و دلیل؛
- ریسک‌های پذیرفته‌شده؛
- API/Protocol contract؛
- permission matrix؛
- session/promotion state machine؛
- roadmap و dependencyها؛
- test plan و acceptance criteria.

**تنها پس از تصویب Design Decision و تکمیل gateهای امنیتی و concurrency، پیاده‌سازی باید شروع شود.**

---

## پایان سند

**وضعیت نهایی این فایل:** پیشنهاد معماری برای بررسی متقابل؛ نه مشخصات اجرایی مصوب و نه ادعای وجود قابلیت‌های Team Collaboration یا VS Code در نسخهٔ فعلی LAPO.
