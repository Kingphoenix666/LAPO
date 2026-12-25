<p align="center"><img src="assets/lapo-banner.svg" alt="LAPO Banner" width="760" /></p>

<h1 align="center">LAPO — ارکستراتور محلی پروژه با هوش مصنوعی</h1>

<p align="center"><strong>ارکستراتور خودکار و فازبندی‌شده برای مدل‌های محلی همراه با اتاق بازبینی چندعامله، همکاری تیمی TeamHub روی TLS 1.3، سرور رسمی MCP و اکستنشن VS Code</strong></p>

<p align="center"><a href="https://github.com/Kingphoenix666/LAPO/releases/tag/v1.6.5"><img src="https://img.shields.io/badge/Release-v1.6.5-2563EB?style=flat-square" alt="Release" /></a> <a href="https://github.com/Kingphoenix666/LAPO/actions/workflows/ci.yml"><img src="https://github.com/Kingphoenix666/LAPO/actions/workflows/ci.yml/badge.svg" alt="CI" /></a> <a href="pyproject.toml"><img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python" /></a> <a href="tests/"><img src="https://img.shields.io/badge/Tests-566%20passed-16A34A?style=flat-square" alt="Tests" /></a> <a href="#شروع-سریع"><img src="https://img.shields.io/badge/Interface-Desktop%20GUI%20%2B%20CLI%20%2B%20MCP-0F766E?style=flat-square" alt="Interface" /></a></p>

<p align="center">
  <code>566 passed · 8 skipped · 0 failed</code> &nbsp;·&nbsp;
  <code>TeamHub TLS 1.3 Smoke: 12/12</code> &nbsp;·&nbsp;
  <code>Observer Smoke: 9/9</code> &nbsp;·&nbsp;
  <code>VS Code Tests: 12/12</code>
</p>

<p align="center">
  <a href="README.md"><strong>English</strong></a> &nbsp;|&nbsp;
  <strong>فارسی (Persian)</strong> &nbsp;|&nbsp;
  <a href="CHANGELOG.md"><strong>تاریخچه تغییرات</strong></a> &nbsp;|&nbsp;
  <a href="docs/releases/v1.6.5.md"><strong>یادداشت انتشار 1.6.5</strong></a> &nbsp;|&nbsp;
  <a href="docs/MULTI_AGENT_REVIEW_GUIDE.fa.md"><strong>راهنمای Multi-Agent</strong></a> &nbsp;|&nbsp;
  <a href="docs/benchmarks/laya-validation.md"><strong>بنچمارک Laya</strong></a> &nbsp;|&nbsp;
  <a href="SECURITY.md"><strong>امنیت</strong></a>
</p>

---

<div dir="rtl">

## چرا LAPO؟

مدل‌های محلی سازگار با OpenAI API (**Strata Engine**، **llama.cpp**، **Ollama**، **LM Studio** و **vLLM**) بسیار توانمندند، اما در پروژه‌های واقعی و چندساعته اغلب فایل‌های بزرگ را خراب می‌کنند، دچار سرریز کانتکست می‌شوند، در حلقه‌های تکراری گیر می‌افتند یا پیش از پاس شدن تست‌ها پایان کار را اعلام می‌کنند.

**LAPO** هر مدل سازگار با OpenAI را درون یک چارچوب مهندسی منظم قرار می‌دهد: **برنامه‌ریزی فازبندی‌شده**، **پچ اتمی چندبخشی**، **گیت‌های اعتبارسنجی واقعی**، **قفل‌گذاری SHA-256 فایل‌ها**، **اسنپ‌شات و بازگشت فوری**، **اتاق بازبینی چندعامله (ReviewRoom)**، **سایدکار اختیاری Laya روی CPU** و **TeamHub** — تا چند هم‌تیمی با مدل‌های هوش مصنوعی محلی خودشان (یا با VS Code) روی **TLS 1.3 پین‌شده** به‌صورت امن در یک پروژه همکاری کنند.

---

## معماری کلی سیستم در یک نگاه

</div>

```mermaid
flowchart LR
    subgraph Host["سیستم میزبان — LAPO Core v1.6.5"]
        Exec["مدل اصلی اجرا — Executor<br/>Strata / llama.cpp / Ollama / LM Studio"]
        Core["هسته ارکستراتور LAPO<br/>Phase Gates · Atomic Patch · SHA-256 Locks · Snapshots"]
        Laya["سایدکار CPU لایا — اختیاری<br/>Adaptive Effort · PowerShell Guard"]
        Journal["ActivityJournal + ReviewRoom<br/>ریویژن‌های SHA-256 · بازبینی مستقل · FindingArbiter"]
        MCP["سرور رسمی MCP و TeamHub<br/>STDIO + Streamable HTTP · Auto-TLS 1.3 · RBAC"]

        Exec <--> Core
        Core -.-> Laya
        Core --> Journal
        Journal -->|"Live Request ایمن"| Core
        Journal <--> MCP
    end

    subgraph Remote["اعضای تیم و IDEها — TLS 1.3 پین‌شده"]
        Member["LAPO Desktop هم‌تیمی<br/>TeamClientHelper + مدل GPU محلی<br/>اعمال سیاست llm_egress_policy"]
        VSCode["اکستنشن VS Code<br/>lapo-vscode-1.6.0.vsix<br/>SSE · Diff بومی · Pairing"]
        ExtMCP["کلاینت‌های MCP خارجی<br/>Claude / Cursor / ایجنت‌های سفارشی"]
    end

    Member <==>|"TLS 1.3 پین‌شده با SHA-256"| MCP
    VSCode <==>|"TLS 1.3 پین‌شده با SHA-256"| MCP
    ExtMCP <-->|"Bearer Token / STDIO"| MCP
```

<div dir="rtl">

---

## قابلیت‌های کلیدی

| ستون اصلی | امکاناتی که LAPO تضمین می‌کند |
| :--- | :--- |
| **اجرای فازبندی‌شده و گیت اعتبارسنجی** | مدیریت برنامه چندفازی (`phase_execution_plan.json`)، اجرای واقعی تست‌ها (`pytest`، `tsc`، `eslint`) با `run_checks` و قفل‌گذاری اتمی فایل‌های تأییدشده (`locks.json`) هنگام `complete_phase`. |
| **ویرایش ایمن فایل‌های بزرگ** | ابزارهای `patch_file`، `multi_patch_file` (مناسب فایل‌های ۵۰ تا ۱۰۰ کیلوبایتی) و `append_file` همراه با **Large-File Rewrite Guard**، **Shrink Guard** و بکاپ خودکار پیش از هر ویرایش. |
| **بهداشت تاریخچه و حفظ KV Cache** | حذف بلوک‌های `<think>` قدیمی و جایگزینی نوشتن فایل‌های حجیم با رسیدهای فشرده (`WRITE STATUS: PENDING / SUCCESS`) برای حفظ **۹۳ تا ۹۵٪+ نرخ استفاده مجدد از کش KV**، همراه با گاردهای **Thought Watchdog** و **Anti-Thrashing**. |
| **بازبینی چندعامله و داور یافته‌ها** | بازبینی مستقل-محور (`ReviewRoom`) برای جلوگیری از هم‌رنگ‌شدن مدل‌ها؛ `FindingArbiter` موارد تکراری را ادغام می‌کند، تعارض‌ها را تشخیص می‌دهد و حداکثر یک `Live Request` معتبر در مرز ایمن تحویل می‌دهد. |
| **همکاری چندسیستمی TeamHub** | گواهی خودکار **Auto-TLS 1.3** (ECDSA P-256) با Pinning سخت‌گیرانهٔ SHA-256 پیش از احراز هویت، دعوت‌نامه تک‌مصرفه `lapo-invite://v1`، موتور `TeamClientHelper` (**Start Assisting Host**)، سیاست `llm_egress_policy`، سشن‌های ایزوله فاز C2، قفل Fencing، پروتکل ۱۱مرحله‌ای Promotion و Pull Mirror یک‌طرفه. |
| **سرور رسمی MCP و اکستنشن VS Code** | سرور رسمی MCP SDK v2 در محیط ایزوله `.venv_mcp`، رجیستری چند-ورک‌اسپیس با Hot-Reload، خزانه رمزنگاری‌شده (DPAPI / POSIX `0600`)، استریم زنده `/events` (SSE) و اکستنشن سبک VS Code (`lapo-vscode-1.6.0.vsix`). |
| **امنیت ترمینال، پروکسی و Rollback** | سه پروفایل صریح ترمینال (`restricted`، `approved_full_access`، `trusted_full_access`)، محافظت از فایل‌های قفل‌شده (`auto_restore` / `warn_only` / `quarantine`)، سوئیچ خودکار پروکسی و اسنپ‌شات دوره‌ای + پایان فاز با بازگشت آنی. |

---

## تغییرات LAPO نسخه 1.6.5

نسخه 1.6.5 یک به‌روزرسانی سخت‌سازی امنیتی و پایداری در سه مرحله روی ترمینال، اسنپ‌شات فایل‌های قفل‌شده و اعتبارسنجی فازهاست:

- **سخت‌سازی گارد ترمینال و ایزوله‌سازی درخت پردازه (Stage 1):** بستن راه‌های دور زدن گارد `.orchestrator/` از طریق کوتیشن/مبهم‌سازی شل و تقویت پاک‌سازی کامل فرآیندهای فرزند با Windows Job Object هنگام Timeout یا توقف.
- **اسنپ‌شات Streaming دیسک‌محور با بازگردانی Fail-Closed (Stage 2):** جایگزینی بافر RAM (`read_bytes`) با استریم ۶۴ کیلوبایتی روی دیسک (`LockedFileSnapshot` + `manifest.json`)، پوشش فایل‌های قفل‌شدهٔ حجیم‌تر از `max_file_size_bytes`، و جلوگیری از بازگردانی تأییدنشده (`LockedFileSnapshotError`) در برابر خطای دیسک یا دستکاری مانیفست/فایل.
- **مانیفست اعتبارسنجی و گارد TOCTOU (Stage 3):** پین کردن دستورات `verification_commands` و اسکریپت‌ها/تنظیمات مرجع آن‌ها با SHA-256 در `<state_dir>/verification_manifest.json` (`VerificationManifest`)؛ دستکاری پیش از اجرا به‌صورت Fail-Closed مسدود می‌شود و تغییر اسکریپت حین اجرا (`VERIFICATION_TOCTOU_VIOLATION`) حتی با `exit_code == 0` نتیجه را نامعتبر می‌کند.

جزئیات کامل در [یادداشت انتشار 1.6.5](docs/releases/v1.6.5.md) آمده است.

---

## تغییرات LAPO نسخه 1.6.4

نسخه 1.6.4 کنترل اپراتور روی فایل‌های قفل‌شده، تنظیمات دقیق پردازش تصویر Vision و سخت‌سازی امنیتی ترمینال را اضافه می‌کند:

- **تب `Executor Requests` و تریاژ Laya:** مدل Executor می‌تواند به‌جای دور زدن قفل یا توقف، با ابزار `request_locked_file_edit` درخواست رسمی باز کردن فایل قفل‌شده ثبت کند. Laya هر درخواست را دسته‌بندی می‌کند (`actionable` / `ignorable` / `review`) و اپراتور (در تب **Executor Requests**) یا ادمین MCP (`lapo_list_executor_requests` و `lapo_decide_executor_request`) می‌تواند با یک کلیک **Approve &amp; Unlock** (انتقال به `Repair Queue` + ارسال `Live Request`) یا **Reject** کند.
- **تنظیمات دلخواه رزولوشن و کیفیت Vision:** امکان تنظیم `vision_max_image_dim` (`0` برای ابعاد اصلی یا `256..2048` پیکسل، پیش‌فرض `1280`) و `vision_jpeg_quality` (`40..95`، پیش‌فرض `85`) در تنظیمات (تب General &amp; Engine) و اعمال زنده (Hot-Reload).
- **گارد سخت‌گیرانه ترمینال برای پوشه داخلی `.orchestrator/`:** هر دستور `run_terminal` که قصد دسترسی به `.orchestrator/quarantine` یا تغییر `.orchestrator/`، `locks.json`، `repair_queue.json`، `executor_requests.json` یا `user_request.json` را داشته باشد در تمام پروفایل‌ها (حتی `trusted_full_access`) پیش از اجرا مسدود می‌شود.

جزئیات کامل در [یادداشت انتشار 1.6.4](docs/releases/v1.6.4.md) آمده است.

---

## تغییرات LAPO نسخه 1.6.3 (Hotfix)

نسخه 1.6.3 یک انتشار Hotfix روی نسخه 1.6.2 برای رفع ناهماهنگی مسیر ذخیره‌سازی state در MCP است:

- **Fallback خودکار پوشهٔ state:** اگر مسیر خارجی `state_dir` در `mcp_registry.json` یا `LAPO_DATA_DIR` فاقد فایل‌های اجرایی واقعی (`usage.json`، `phase_execution_plan.json`، `reports/` و ...) باشد اما پوشهٔ `<workspace>/.orchestrator/` دادهٔ واقعی داشته باشد، LAPO به‌صورت خودکار از `<workspace>/.orchestrator/` می‌خواند تا ابزارهای `lapo_get_usage`، `lapo_get_report` و `lapo_get_phase_plan` خروجی کامل برگردانند.
- **به‌روزرسانی `state_dir` در همگام‌سازی رجیستری:** متد `McpServerManager.sync_registry()` هنگام تغییر تنظیمات ذخیره‌سازی state، مقدار `state_dir` ورک‌اسپیس فعال را به‌روزرسانی می‌کند.

جزئیات در [یادداشت انتشار Hotfix 1.6.3](docs/releases/v1.6.3.md) و [گزارش بنچمارک Flower و تأیید زندهٔ 1.6.3](docs/benchmarks/flower-v1.6.3-huihui-qwen4.md) آمده است.

---

## تغییرات LAPO نسخه 1.6.2

در نسخه 1.6.2 مرز بین Executor، سرویس Observer Runner، مسیریابی Laya و گیت پایان فاز قابل‌اعتمادتر شده است:

- پیش از ورود به انتظار طولانی تأیید، شروع Runner و پذیرش وظیفه Review بررسی می‌شود؛ نبود Provider یا خطای تنظیمات، پیام مشخص و قابل‌اقدام می‌دهد.
- Review ردشده توسط Laya یا Review بدون Evidence دیگر نمی‌تواند باعث تأیید خودکار Phase شود. Lead Reviewer باید واقعاً در بررسی مستقل همان Phase حضور داشته باشد.
- شکست Provider، Review ناقص و خطای Runner برای همان Phase ثبت می‌شود و از طریق وضعیت MCP قابل مشاهده است.
- اگر MCP بدون Phase Plan فعال فایلی را تغییر دهد، هشدار صریحی برمی‌گرداند که آن Revision به‌طور خودکار وارد Observer Review فازبندی‌شده نمی‌شود.
- کشف چند Workspace، Workspace اصلی سرور را از Default تنظیم‌شده جدا می‌کند و در صورت اختلاف، هشدار و Alias پیشنهادی می‌دهد؛ Default به‌صورت خودکار تغییر نمی‌کند.

هویت Observer همچنان فقط‌خواندنی است؛ Observer می‌تواند سورس را بررسی کند و Finding مستند ثبت کند، اما اجازه تغییر فایل، اجرای Check یا کنترل Executor را ندارد. جزئیات در [یادداشت انتشار 1.6.2](docs/releases/v1.6.2.md) آمده است.

---

## تغییرات مهم در نسخه v1.6.0

### ۱. TeamHub — همکاری هم‌زمان مدل‌های AI روی چند سیستم با TLS 1.3 (`lapo/team/`)

چند برنامه‌نویس که هرکدام مدل هوش مصنوعی محلی خودشان (Strata، Ollama، LM Studio) را روی سیستم خود دارند می‌توانند با یک کد دعوت‌نامه تک‌مصرفه به پروژهٔ Host وصل شوند و بدون دسترسی نوشتن مستقیم روی پوشهٔ اصلی و بدون خروج کد خلاف سیاست Host، به مدل اصلی کمک کنند.

</div>

```mermaid
sequenceDiagram
    autonumber
    participant H as میزبان Host --team-host --auto-tls
    participant C as هم‌تیمی LAPO TeamClientHelper
    participant L as مدل AI محلی هم‌تیمی Strata/Ollama

    H->>C: ارسال کد تک‌مصرفه lapo-invite://v1 با cert_sha256 و llm_egress_policy
    C->>H: Handshake روی TLS 1.3 + بررسی پین SHA-256 با نشت ۰ بایت در عدم تطابق
    C->>H: POST /api/v1/team/pair -> دریافت device_token رمزنگاری‌شده با نقش Observer
    C->>C: تطبیق آدرس مدل محلی با سیاست llm_egress_policy
    loop در طول اجرای پروژه روی Host
        C->>H: ارسال Heartbeat + خواندن /api/v1/review/activity و /file-revision
        C->>L: بازبینی محلی ریویژن‌های جدید Host
        L-->>C: خروجی JSON شامل یافته و پیشنهاد اصلاح
        C->>H: POST /api/v1/review/findings + /suggestions
        H->>H: ارزیابی توسط FindingArbiter -> صف‌بندی Live Request برای مدل Host
    end
```

<div dir="rtl">

* **فاز C1 (Auto-TLS 1.3 بدون دردسر و هاب Observer):** تولید خودکار گواهی ECDSA P-256 (با Fallback خودکار روی `.venv_mcp` و `openssl.exe` همراه Git در ویندوز)، Pinning پیش از احراز هویت (`TlsPinMismatchError` با **۰ بایت** نشت داده)، دعوت‌نامه تک‌مصرفه `lapo-invite://v1` (بدون ذخیرهٔ توکن خام روی دیسک)، حضور زنده (Presence Heartbeat)، قطع دسترسی آنی (HTTP `401` + بسته شدن استریم SSE با `event: revoked`) و دکمه‌های **`Delete Device` / `Delete Invite` / `Clear Inactive`** در رابط کاربری.
* **دستیار هوشمند سمت کلاینت (`TeamClientHelper`):** یکپارچه در **Settings ← Team Hub** با دکمهٔ **Start Assisting Host (AI Helper)** و اعمال سخت‌گیرانهٔ `llm_egress_policy` پیش از ارسال هر تکه کد.
* **فاز C2 (محافظت از پوشهٔ Canonical):** سشن‌های ویرایش ایزوله (`git worktree` / Managed Snapshot)، مدیریت قفل با `fencing_token` یکنواخت (`CollaborationLeaseManager`)، پروتکل ۱۱مرحله‌ای `PromotionService` همراه با بکاپ پیش از اعمال، Rollback جبرانی و بازیابی پس از کرش، و Pull Mirror اختیاری فقط‌خواندنی با اعتبارسنجی SHA-256.

### ۲. نظارت چندعامله و اتاق بازبینی ایزوله (`lapo/review/`)

</div>

```mermaid
flowchart LR
    A["کامیت مدل اجرا<br/>write_file / patch_file"] --> B["ActivityJournal<br/>اسنپ‌شات SHA-256 + Diff"]
    B --> C["مرحله A: بازبینی مستقل<br/>مدل‌ها نتیجه هم را نمی‌بینند"]
    C --> D["مرحله B: بازبینی متقابل<br/>بازشدن بحث پس از تکمیل مرحله A"]
    D --> E["FindingArbiter<br/>ادغام تکراری‌ها · تشخیص تعارض · سیاست اختیار"]
    E -->|"تأییدشده"| F["ReviewLiveRequestBridge<br/>حداکثر ۱ درخواست هم‌زمان در مرز ایمن"]
    E -->|"تعارض / تایید دستی"| G["پنل Multi-Agent Review / CLI<br/>تأیید یا رد توسط کاربر"]
    F --> H["مدل اصلی Host اصلاح را اعمال می‌کند"]
```

<div dir="rtl">

* پشتیبانی از مدل‌های ناظر داخلی (OpenAI، Gemini، روترهای OpenAI-compatible با پروکسی مستقل و تخصیص لایه‌های پیچیدگی Laya) و ناظرهای خارجی از طریق MCP و TeamHub.
* هفت حالت صریح اختیار (`authority_mode`): `user_only` *(پیش‌فرض)*، `manual_approval`، `single_owner`، `primary_with_fallback`، `consensus`، `coordinator_only` و `disabled`.
* راهنمای کامل تنظیمات: **[راهنمای Multi-Agent Review (فارسی)](docs/MULTI_AGENT_REVIEW_GUIDE.fa.md)** · **[English Guide](docs/MULTI_AGENT_REVIEW_GUIDE.md)**.

### ۳. سرور رسمی MCP و اکستنشن VS Code (`lapo/mcp/`, `vscode-extension/`)

* **سرور MCP چند-ورک‌اسپیس (SDK v2):** اجرا در محیط ایزوله `.venv_mcp` با دو حالت STDIO و Streamable HTTP، رجیستری با Hot-Reload، قوانین دسترسی سفارشی، خزانه رمزنگاری‌شدهٔ خارج از پروژه (DPAPI / POSIX `0600`)، استریم زنده `/events` و اعمال تقاطع مجوزها (`Identity Permission ∩ Workspace Rule`).
* **اکستنشن سبک VS Code (`lapo-vscode-1.6.0.vsix`):** مذاکرهٔ قرارداد 1.0/1.1، نمایشگرهای بومی Phase Plan، قفل فایل‌ها، Review Board، Diff فقط‌خواندنی ریویژن‌ها، نگهداری توکن در `SecretStorage` سیستم‌عامل، پشتیبانی بومی از **TLS 1.3 پین‌شده (`lapo.tlsCertSha256`)** و دستور **`LAPO: Pair with TeamHub Host (Invite URI)`**.
* **تله‌متری `/api/native` در Strata Desktop و همگام‌سازی بین‌پراسسی:** دریافت کامل متریک‌های سخت‌افزاری Strata و همگام‌سازی خودکار `LiveRequestManager` روی دیسک تا درخواست‌های ارسال‌شده از MCP/TeamHub بلافاصله به `ProjectOrchestrator` در حال اجرا برسند.

---

## کارنامهٔ اعتبارسنجی و تست‌ها (نسخه v1.6.0)

| سوییت تست | دستور اجرا | نتیجه | پوشش اعتبارسنجی |
| :--- | :--- | :---: | :--- |
| **سوییت کامل پایتون** | `pytest -q` | **479 passed, 0 failed** | هسته ارکستراتور، Strata، Laya، MCP STDIO/HTTP، Multi-Agent Review، TeamHub C1/C2، GUI و CLI |
| **تست امنیتی و چندمدلی TeamHub** | `python -m tools.team_smoke` | **12 / 12 PASS** | Auto-TLS 1.3 و Pinning (نشت ۰ بایت)، توکن اشتباه/Legacy (`401`)، جعل هدر پروکسی (`401`)، Invite، Revoke (HTTP + SSE)، IP Allowlist، RBAC، فاز C2، Pull Mirror، **T11 دستیار AI ریموت** و **T12 اجماع ۲/۲ دو عضو ریموت** |
| **تست ساب‌پراسس واقعی `uvicorn`** | `python -m tools.team_smoke --mode host-subprocess` | **5 / 5 PASS** | اجرای واقعی `lapo.mcp --team-host --auto-tls` روی TLSv1.3 |
| **پروب زنده روی LAPO Desktop** | `python -m tools.team_smoke --mode live` | **4 / 4 PASS** | تست زنده روی Host واقعی (`TLSv1.3`، رد Pin/توکن اشتباه و Pairing واقعی) |
| **تست تزریق خطای Observerها** | `python -m tools.observer_smoke --mode mock` | **9 / 9 PASS** | تایم‌اوت، Quorum، Retry روی `429`/`404`/`500`، برش پاسخ و تعارض ناظرها |
| **تست زندهٔ چندعاملی روی Strata** | `python -m tools.observer_smoke --mode strata-e2e` | **8 / 8 تأییدشده** | اجرای زنده با Qwen4 + Strata و حلقهٔ اصلاح با Live Request |
| **سوییت اکستنشن VS Code** | `cd vscode-extension && npm test` | **12 / 12 PASS** | قرارداد 1.0/1.1، CSP و سانسور توکن، SSE Reconnect، **TLS 1.3 پین‌شده و Pairing** |

---

## بنچمارک Laya — نتایج SWE-bench Live (نسخه v1.5.0)

ارزیابی کنترل‌شدهٔ A/B روی **LAPO + Qwen4 (`qwen4-35b-a3b-gsq-rco-iq3_xxs`) + Strata `0.1.79`** با ۵ وظیفهٔ تأییدشده (`GOLD=PASS`) از `microsoft/SWE-bench-Live/MultiLang` (ارزیاب رسمی Docker). روش‌شناسی کامل، نتایج تک‌تک وظایف و محدودیت‌ها در **[گزارش اعتبارسنجی Laya](docs/benchmarks/laya-validation.md)** آمده است.

> **نتیجهٔ اصلی:** نرخ حل رسمی با Laya روشن **۴ از ۵ (۸۰٪)** در برابر **۲ از ۵ (۴۰٪)** با Laya خاموش (**۴۰+ واحد درصد**)، همراه با **۱۹.۷٪ کاهش زمان کل** (با احتساب ۱۰ دقیقه سربار CPU سایدکار) و **۵۷.۵٪ کاهش توکن‌های Reasoning**. *این نتیجه روی نمونهٔ ۵وظیفه‌ای به‌دست آمده و تضمین عمومی محسوب نمی‌شود.*

</div>

```mermaid
xychart-beta
    title "SWE-bench Live Official Resolved Rate (5 Verified Tasks)"
    x-axis ["Laya OFF", "Laya ON"]
    y-axis "Resolved (%)" 0 --> 100
    bar [40, 80]
```

```mermaid
xychart-beta
    title "Aggregate Reasoning Tokens (Thousands — Lower Is Better)"
    x-axis ["Laya OFF", "Laya ON"]
    y-axis "Tokens (K)" 0 --> 350
    bar [323.3, 137.3]
```

```mermaid
xychart-beta
    title "Aggregate Wall-Clock Time (Minutes, Incl. Sidecar CPU Overhead)"
    x-axis ["Laya OFF", "Laya ON"]
    y-axis "Minutes" 0 --> 110
    bar [101.8, 81.7]
```

<div dir="rtl">

| شاخص تجمیعی (۵ وظیفهٔ جفت‌شده) | Laya خاموش | Laya روشن | تغییر |
| :--- | ---: | ---: | ---: |
| **نرخ حل رسمی** | `2 / 5 (40.0%)` | **`4 / 5 (80.0%)`** | **+۲ مسئله / +۴۰ واحد درصد** |
| **زمان کل اجرا** | `101.8 دقیقه` | **`81.7 دقیقه`** | **۱۹.۷٪ کاهش** |
| **توکن‌های Reasoning** | `323,293` | **`137,250`** | **۵۷.۵٪ کاهش** |
| **توکن‌های Prompt تجمعی** | `12.10M` | `13.41M` | `10.8%+` |
| **تعداد درخواست مدل** | `273` | `299` | `9.5%+` |

**نتیجهٔ تک‌تک وظایف:** `openai-agents-js` موفق/موفق · `less.js` ناموفق/موفق · `preact` ناموفق/موفق · `base-ui` ناموفق/ناموفق · `adm-zip` موفق/موفق.

---

## شروع سریع

### ۱. نصب از سورس

</div>

```bash
git clone https://github.com/Kingphoenix666/LAPO.git
cd LAPO
pip install -e .
```

<div dir="rtl">

یا فایل `.whl` آماده را مستقیماً از بخش [GitHub Releases](https://github.com/Kingphoenix666/LAPO/releases/tag/v1.6.0) دریافت و نصب کنید.

### ۲. اجرای LAPO

</div>

```bash
lapo                  # اجرای رابط گرافیکی (در ویندوز می‌توانید run_windows.bat را اجرا کنید)
```

<div dir="rtl">

### ۳. اختیاری: راه‌اندازی سرور MCP و TeamHub Host (`.venv_mcp`)

</div>

```powershell
# ساخت محیط مجازی ایزوله Python 3.11+ برای MCP SDK v2
py -3.11 -m venv .venv_mcp
.\.venv_mcp\Scripts\pip.exe install -r tools\mcp_server\requirements.txt
```

<div dir="rtl">

سپس در **LAPO Desktop ← Settings ← Team Hub**:
1. تیک‌های **Enable TeamHub Host Mode** و **Auto-TLS 1.3 (ECDSA P-256 + SHA-256 Pinning)** را بزنید و روی **Ensure Cert** کلیک کنید.
2. از تب **MCP &amp; State** سرور MCP را روشن کنید.
3. یک کد دعوت‌نامه تک‌مصرفه (`lapo-invite://v1?...`) بسازید و به‌صورت خصوصی برای هم‌تیمی بفرستید.
4. در LAPO Desktop هم‌تیمی (**Settings ← Team Hub**): کد را وارد کنید ← **Pair &amp; Save Token to Vault** ← روی **Start Assisting Host (AI Helper)** کلیک کنید.

### ۴. اختیاری: نصب اکستنشن VS Code

</div>

```powershell
code --install-extension lapo-vscode-1.6.0.vsix --force
```

<div dir="rtl">

کلید `Ctrl+Shift+P` را بزنید و دستور **`LAPO: Pair with TeamHub Host (Invite URI)`** را برای اتصال امن TLS 1.3 پین‌شده انتخاب کنید (یا **`LAPO: Connect to Server`** برای اتصال HTTP محلی).

### ۵. اختیاری: راه‌اندازی سایدکار CPU لایا (`.venv_laya`)

</div>

```powershell
py -3.11 -m venv .venv_laya
.\.venv_laya\Scripts\pip.exe install -r tools\laya_sidecar\requirements.txt
```

<div dir="rtl">

### ۶. اجرای تست‌ها و کیت‌های Smoke Test

</div>

```bash
pytest -q                                         # کل سوییت رگرسیون (479 تست)
python -m tools.team_smoke                        # 12/12 سناریوی امنیتی TLS 1.3 و همکاری AI
python -m tools.team_smoke --mode host-subprocess # 5/5 تست ساب‌پراسس واقعی uvicorn
python -m tools.observer_smoke --mode mock        # 9/9 تست تزریق خطای Multi-Agent
```

<div dir="rtl">

---

## تنظیمات کلیدی، ساختار پوشه وضعیت و تاریخچه نسخه‌های قبلی

<details>
<summary><strong>مرجع تنظیمات کلیدی (<code>RuntimeConfig</code>) و ساختار پوشه <code>.orchestrator/</code></strong></summary>

| پارامتر | پیش‌فرض | کاربرد |
| :--- | :--- | :--- |
| `context_setting` | `"auto"` | تشخیص خودکار سقف کانتکست یا تعیین دستی (`64K`، `256K`، `512K`). |
| `compaction_threshold_pct` | `0.75` | فعال‌سازی Compaction کامل در ۷۵٪ ظرفیت کانتکست. |
| `write_compaction_min_chars` | `4000` | فشرده‌سازی نوشتن فایل‌های بزرگ در تاریخچه به رسید وضعیت (قابل Hot-Reload). |
| `large_file_rewrite_min_bytes` / `min_lines` | `15360` / `300` | محافظت از فایل‌های بزرگ در برابر بازنویسی کامل و هدایت به `multi_patch_file`. |
| `max_same_file_edits` / `max_read_probe_streak` | `4` / `6` | آستانه گاردهای Anti-Thrashing و Read/Probe Stall. |
| `terminal.profile` | `"restricted"` | `restricted`، `approved_full_access` یا `trusted_full_access`. |
| `terminal.locked_file_policy` | `"auto_restore"` | `auto_restore`، `warn_only` یا `quarantine`. |
| `backup.periodic_interval_value` | `30` دقیقه | اسنپ‌شات دوره‌ای در کنار بکاپ پایان هر فاز. |
| `mcp.team_host_mode` / `auto_tls` | `false` / `true` | فعال‌سازی TeamHub Host روی TLS 1.3 (توکن Legacy غیرفعال می‌شود). |

</div>

```text
<workspace>/
└── .orchestrator/                  # یا به‌صورت مجزا در <LAPO_DATA_DIR>/state/
    ├── project_settings.json       # تنظیمات پروژه (بدون کلید API)
    ├── phase_execution_plan.json   # برنامه فازها، دستورات تست و وضعیت
    ├── locks.json                  # فهرست فایل‌های قفل‌شده هر فاز (SHA-256)
    ├── journal.json                # تاریخچه قابل ادامه (Resume)
    ├── review_policy.json          # سیاست Multi-Agent Review و FindingArbiter
    ├── review_journal/             # ActivityJournal و اسنپ‌شات‌های تغییرناپذیر
    ├── review_room/                # یافته‌ها، بحث‌ها و پیشنهادهای Live Request
    ├── usage.json                  # آمار مصرف توکن، KV Cache و تله‌متری سخت‌افزاری
    ├── backups/                    # بکاپ خودکار فایل‌ها و فازها
    └── reports/                    # گزارش‌های اعتبارسنجی و ممیزی
```

<div dir="rtl">

</details>

<details>
<summary><strong>خلاصه نسخه‌های قبلی و بنچمارک‌های تاریخی (v1.5.0 و v1.4.3–v1.4.9)</strong></summary>

* **نسخه v1.5.0 (لایه نظارت Laya روی CPU):** افزودن سایدکار ایزوله محلی (`disabled` / `shadow` / `active`)، تنظیم پویای `reasoning_effort` در Qwen4، نظارت پیش و پس از PowerShell همراه با کش و fast-skip و اصلاح استریم SSE استراتا. جزئیات کامل در [`docs/releases/v1.5.0.md`](docs/releases/v1.5.0.md) و [`docs/benchmarks/laya-validation.md`](docs/benchmarks/laya-validation.md).
* **نسخه v1.4.9 (سازگاری کامل OpenAI-Compatible):** ایزوله‌سازی کامل پروب‌های Strata در برابر سایر سرورها (LM Studio، Ollama، Bionic، vLLM و APIهای ابری)، Fail-Fast دقیق روی خطاهای HTTP، سخت‌سازی SSE چندابزاری و سانسور هدفمند اعتبارنامه‌ها.
* **نسخه v1.4.8 (بنچمارک ارکستریشن Qwen4 + Strata — نمونهٔ `N=1`):** تکمیل `27/27` فاز در ۳ اجرای مستقل ۹ فازی (`581` درخواست مدل، `752` فراخوانی ابزار، `0` خطا/Retry/Compaction، `93.99%–95.57%` استفاده مجدد از کش KV و فشرده‌سازی `3,995,686` کاراکتر تاریخچه). جزئیات کامل و محدودیت‌ها در [`examples/qwen4-strata-benchmark/v1.4.8-three-config/REPORT.md`](examples/qwen4-strata-benchmark/v1.4.8-three-config/REPORT.md).
* **نسخه‌های v1.4.3 تا v1.4.7:** پشتیبانی `reasoning_effort` روی Strata `q4_lite`، پروفایل Thinking برای Qwen4، پارامتر `seed`، ابزارهای `lapo.benchmark_capture` و `lapo.benchmark_artifacts`، Hot-Reload آستانه Write Compaction و راه‌اندازی GitHub Actions CI. جزئیات کامل در [`CHANGELOG.md`](CHANGELOG.md).

</details>

---

## فهرست مستندات

| سند | توضیحات |
| :--- | :--- |
| **[راهنمای Multi-Agent Review (فارسی)](docs/MULTI_AGENT_REVIEW_GUIDE.fa.md)** · **[English](docs/MULTI_AGENT_REVIEW_GUIDE.md)** | راهنمای کامل اتاق بازبینی، حالت‌های اختیار، کلیدهای Vault و الگوهای پیکربندی. |
| **[راهنمای Smoke Test تیم‌هاب](docs/TEAMHUB_SMOKE_TEST.md)** | اجرای ۱۲ سناریوی امنیتی TLS 1.3، فاز C2، دستیار AI ریموت، ساب‌پراسس و پروب زنده. |
| **[راهنمای Smoke Test ناظرها](docs/OBSERVER_SMOKE_TEST.md)** | تست‌های تزریق خطا (`9/9`) و اجرای زنده روی Strata (`E1`–`E8`). |
| **[گزارش اعتبارسنجی و بنچمارک Laya](docs/benchmarks/laya-validation.md)** | نتایج رسمی A/B روی SWE-bench Live، آزمایش‌های Flower/OpsDesk و محدودیت‌های آماری. |
| **[گزارش بنچمارک Flower و هات‌فیکس v1.6.3](docs/benchmarks/flower-v1.6.3-huihui-qwen4.md)** | اجرای زندهٔ ۹ فازی پروژه Flower با `Huihui-Qwen4-35B-A3B` روی Strata `0.2.38`/`0.1.89` و Laya `0.6.0` (`116.25 tok/s`، `96.59%` کش KV، `65/65` تست) و تأیید زندهٔ هات‌فیکس 1.6.3. |
| **[سند معماری TeamHub و VS Code](docs/LAPO_TEAM_VSCODE_ARCHITECTURE_DECISION.md)** | اصول امنیتی و تصمیم معماری TLS 1.3 Pinning، سشن‌های ایزوله، قفل‌ها و Promotion. |
| **[سیاست امنیتی](SECURITY.md)** | مدل تهدید، ایزوله‌سازی Vault و گزارش آسیب‌پذیری. |

---

## نقشه راه (پس از v1.6.0)

* **پنل کامل TeamHub و سشن‌های فاز C2 در VS Code:** ایجاد سشن ایزوله و تأیید پروتکل ۱۱مرحله‌ای Promotion مستقیم از نوار کناری VS Code.
* **گسترش کالیبراسیون Laya و بنچمارک‌های چندتکراری (`N>1`):** افزایش تعداد وظایف SWE-bench Live و کالیبراسیون دقیق‌تر باندهای `auto`.
* **اعتبارسنجی خودکار مرورگر (Playwright E2E):** تست خودکار رابط کاربری برای وب‌اپلیکیشن‌های تولیدشده.

</div>
