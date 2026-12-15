<p align="center"><img src="assets/lapo-banner.svg" alt="LAPO Banner" width="760" /></p>

<h1 align="center">LAPO — ارکستراتور محلی پروژه با هوش مصنوعی</h1>

<p align="center"><strong>ارکستراتور خودکار و فازبندی‌شده برای اجرای پروژه‌های واقعی روی مدل‌های محلی سازگار با OpenAI API</strong></p>

<p align="center"><a href="https://github.com/Kingphoenix666/LAPO/releases/tag/v1.5.0"><img src="https://img.shields.io/badge/Release-v1.5.0-2563EB?style=flat-square" alt="Release" /></a> <a href="https://github.com/Kingphoenix666/LAPO/actions/workflows/ci.yml"><img src="https://github.com/Kingphoenix666/LAPO/actions/workflows/ci.yml/badge.svg" alt="CI" /></a> <a href="pyproject.toml"><img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python" /></a> <a href="tests/"><img src="https://img.shields.io/badge/Tests-273%20passed-16A34A?style=flat-square" alt="Tests" /></a> <a href="#شروع-سریع"><img src="https://img.shields.io/badge/Interface-Desktop%20GUI%20%2B%20CLI-0F766E?style=flat-square" alt="Interface" /></a></p>

<p align="center"><a href="README.md"><strong>English</strong></a> &nbsp;|&nbsp; <strong>فارسی</strong> &nbsp;|&nbsp; <a href="CHANGELOG.md"><strong>تاریخچه تغییرات (Changelog)</strong></a></p>

---

<div dir="rtl">

## معرفی

**LAPO (Local AI Project Orchestrator)** سرورهای استنتاج محلی سازگار با OpenAI API (مانند **Strata Engine**، **llama.cpp**، **Ollama** و **LM Studio**) را به یک عامل مهندسی نرم‌افزار پایدار تبدیل می‌کند که می‌تواند جلسات چندساعته و چندفازی را روی کدبیس‌های واقعی و بدون نیاز به نظارت مداوم اجرا کند.

به‌جای اینکه مدل محلی فایل‌های بزرگ را خراب کند، دچار سرریز کانتکست شود یا بدون پاس شدن تست‌ها پایان کار را اعلام کند، LAPO با **برنامه فازبندی‌شده**، **پچ اتمی چندبخشی**، **گیت‌های اعتبارسنجی واقعی**، **قفل‌گذاری فایل‌ها** و **بکاپ/بازگشت فوری** مسیر اجرا را کنترل می‌کند.

---

## قابلیت‌های کلیدی

| بخش | امکانات ارائه‌شده در LAPO |
| :--- | :--- |
| **اجرای فازبندی‌شده و Phase Gate** | مدیریت برنامه چندفازی (`phase_execution_plan.json`)، اجرای خودکار چک‌های هر فاز (`run_checks` مانند `tsc`، `eslint` و `pytest`) و قفل‌گذاری اتمی فایل‌های تکمیل‌شده (`locks.json`) هنگام `complete_phase`. |
| **ویرایش امن فایل‌های بزرگ** | ابزارهای `patch_file`، `multi_patch_file` (اعمال چند پچ اتمی روی فایل‌های ۵۰ تا ۱۰۰ کیلوبایتی بدون بازنویسی کامل) و `append_file` همراه با **Large-File Rewrite Guard**، **Shrink Guard** و بکاپ خودکار پیش از هر ویرایش. |
| **مدیریت کانتکست و گاردهای پایداری** | حذف متن تفکر (`reasoning`) از نوبت‌های قدیمی، خلاصه‌سازی هوشمند نوشتن فایل‌های بزرگ با رسید وضعیت دقیق (`WRITE STATUS: PENDING / SUCCESS`) و خلاصه نمادها، به همراه گاردهای **Thought Watchdog**، **Anti-Thrashing** و **Read/Probe Stall**. |
| **سیستم Skill فقط‌خواندنی** | ابزارهای `list_skills` و `read_skill` با خواندن تکه‌تکه خطوط، خروجی یکدست `read_paths`، پشتیبانی از نام یکتای فایل، اعلام `candidates` در حالت ابهام و مسدودسازی کامل Path Traversal. |
| **امنیت ترمینال و Failover پروکسی** | سه سطح دسترسی ترمینال (`restricted`، `approved_full_access` و `trusted_full_access`)، محافظت از فایل‌های قفل‌شده (`auto_restore` / `warn_only` / `quarantine`)، پوشش UTF-8 برای PowerShell در ویندوز، ذخیره لاگ‌های بلند در فایل و سوئیچ خودکار پروکسی اصلی/پشتیبان با دور زدن خودکار آدرس‌های لوکال و LAN. |
| **اسنپ‌شات و بازگشت (Rollback)** | بکاپ خودکار در پایان هر فاز (Milestone) + بکاپ دوره‌ای زمان‌بندی‌شده (پیش‌فرض هر ۳۰ دقیقه) همراه با بازگشت آنی و ساخت خودکار نسخه ایمن `pre_rollback`. |
| **پروفایل‌های HotRod برای Strata** | پروفایل‌های آماده اجرا (`gyro_m_256k_native`، `gyro_m_512k`، `coder_iq1_m_128k`، `coder_iq1_m_64k` و `coder_iq1_m_64k_mtp_int8`) با تله‌متری زنده موتور. |

---

<!-- LAPO_FA_V150_WN_START -->
## تغییرات نسخه v1.5.0
- **یکپارچه‌سازی اختیاری لایه نظارت Laya (`disabled` / `shadow` / `active`):** افزودن یک سایدکار محلی و ایزوله روی CPU (`tools/laya_sidecar/server.py`) در محیط مجازی جداگانه (`.venv_laya`) از طریق HTTP محلی، در کنار Qwen4 و بدون نیاز به تغییر در هستهٔ Strata (تأییدشده روی Strata `0.1.79` / `0.2.31`).
- **تنظیم پویا و اختیاری `reasoning_effort` در Qwen4:** نگاشت سطح پیچیدگی کالیبره‌شده (`SIMPLE` / `NORMAL` / `COMPLEX` / `CRITICAL`) به سطوح موجود `reasoning_effort`، با حفظ نقش LAPO به‌عنوان مرجع ارکستریشن و سیاست ایمنی.
- **نظارت پیش و پس از اجرای PowerShell با Fallback ایمن:** افزودن سیگنال نظارتی روی دستورات ترمینال همراه با کش دستورات تکراری و گزینهٔ رد سریع بررسی پس از اجرا برای خروجی‌های تمیز (`exit_code=0`). سیاست قطعی LAPO همچنان مرجع نهایی است و در صورت قطعی سایدکار، سیستم به‌طور ایمن به رفتار پایه بازمی‌گردد.
- **تنظیمات کامل GUI و CLI:** افزودن تب جدید **Laya Supervision** در پنجرهٔ تنظیمات، نشانگر وضعیت `Laya:` در نوار پایین، فلگ‌های کامل `--laya-*`، برچسب فاز زنده (`[LOG-P#/N]`) در لاگ ترمینال و عنوان زندهٔ پنجره.
- **رفع باگ استریم SSE در Strata:** اصلاح پارس استریم زنده هنگام ارسال خطوط ضربان `: keep-alive` در ابتدای پاسخ.
<!-- LAPO_FA_V150_WN_END -->

## بنچمارک Laya — نتایج SWE-bench Live در نسخهٔ v1.5.0
این مهم‌ترین شاهد بنچمارک برای پروفایل LAPO v1.5.0 با Laya فعال است. روش‌شناسی کامل، نتایج هر وظیفه، موارد حذف‌شده و محدودیت‌ها در **[گزارش اعتبارسنجی و بنچمارک Laya](docs/benchmarks/laya-validation.md)** ثبت شده‌اند.

### ارزیابی رسمی جفت‌شده (پنج وظیفه با `GOLD=PASS`)

> **نتیجهٔ اصلی:** نرخ حل رسمی با Laya روشن **۴ از ۵ (۸۰٪)** و با Laya خاموش **۲ از ۵ (۴۰٪)** بود؛ یعنی در این نمونهٔ پنج‌وظیفه‌ای، دو مسئلهٔ بیشتر و **۴۰ واحد درصد** بهبود توصیفی.

```mermaid
xychart-beta
    title "Official resolved rate — 5 verified tasks"
    x-axis ["Laya OFF", "Laya ON"]
    y-axis "Resolved (%)" 0 --> 100
    bar [40, 80]
```

| شاخص تجمیعی | Laya خاموش | Laya روشن | تغییر |
| :--- | ---: | ---: | ---: |
| **نرخ حل رسمی** | `۲/۵ (۴۰٪)` | `۴/۵ (۸۰٪)` | **۴۰+ واحد درصد** |
| **زمان کل اجرا** | `۱۰۱.۸ دقیقه` | `۸۱.۷ دقیقه` | **۱۹.۷٪ کاهش** |
| **توکن‌های Reasoning** | `۳۲۳٬۲۹۳` | `۱۳۷٬۲۵۰` | **۵۷.۵٪ کاهش** |
| **توکن‌های Prompt تجمعی** | `۱۲.۱۰ میلیون` | `۱۳.۴۱ میلیون` | **۱۰.۸٪ افزایش** |
| **درخواست‌های مدل** | `۲۷۳` | `۲۹۹` | **۹.۵٪ افزایش** |

**نتیجهٔ تک‌تک وظایف:** `openai-agents-js` موفق/موفق · `less.js` ناموفق/موفق · `preact` ناموفق/موفق · `base-ui` ناموفق/ناموفق · `adm-zip` موفق/موفق.

**تفسیر و محدودیت‌ها:**
- نتیجهٔ جفت‌شده شامل **۲ برد برای Laya روشن، صفر برد برای Laya خاموش و ۳ تساوی** است. این یک نشانهٔ مثبت است، اما پنج جفت وظیفه برای اثبات آماری قطعی یا تعمیم به همهٔ پروژه‌ها کافی نیست.
- زمان Run B شامل **`598.96` ثانیه (حدود ۱۰ دقیقه) سربار واقعی CPU سایدکار Laya** نیز هست؛ بنابراین کاهش زمان کل پس از محاسبهٔ این سربار به دست آمده است.
- با وجود کاهش توکن‌های Reasoning، توکن‌های Prompt و تعداد درخواست‌های مدل افزایش یافته‌اند؛ بنابراین کاهش مصرف به همهٔ انواع توکن یا درخواست‌ها تعمیم ندارد.
- در Task 08 (`mui__base-ui-2591`)، اجرای Laya روشن **۵۹٪ طولانی‌تر** شد. علت شناسایی‌شده، باگ گیت سخت‌گیرانهٔ `json_validate` در LAPO 1.5.0 و رد شدن فایل‌های معتبر JSONC بود؛ این موضوع یک مسئلهٔ مستقل در ارکستراتور است و راهکار پیشنهادی آن در گزارش کامل آمده است.
- Task 09 نشان می‌دهد سربار CPU سایدکار ممکن است در وظایف کوتاه، صرفه‌جویی حاصل از کاهش Reasoning را از نظر زمان اجرا خنثی کند.

این مقایسه، پروفایل سیاستی **LAPO با Laya فعال** را در برابر اجرای ثابت `xhigh` می‌سنجد؛ اثر تنظیم پویای Reasoning را از نظارت PowerShell به‌صورت مستقل جدا نمی‌کند و فقط برای پیکربندی آزمایش‌شدهٔ LAPO/Qwen4/Strata معتبر است.


---

## تغییرات نسخه v1.4.9
- **سازگاری کامل با APIهای OpenAI-Compatible و ایزوله‌سازی Strata:** حذف کامل نشت CLI محلی و پروب‌های اختصاصی Strata (`/props`، `/slots`، `/status`، `/tokenize`، `/metrics`، `/unload`) هنگام اتصال به سرورهای کلود یا سرورهای محلی غیر-Strata (مانند LM Studio، Bionic، Ollama و vLLM).
- **مدیریت دقیق خطاهای HTTP بر اساس Endpoint و Retry محدود پارامترها:** توقف سریع (Fail-Fast) روی خطاهای قطعی `401`/`403`/`404`/`405`/`501` در `/chat/completions`، تفکیک `404`/`405` در `/models` از آمادگی چت، رعایت هدر `Retry-After` در خطای `429` بدون ارسال پروب اضافی، و تکرار محدود و ثبت‌شده برای پارامترهای اختیاری ردشده (`stream_options`، `seed`، `reasoning_effort`، `reasoning_budget_tokens`، `max_tokens` به `max_completion_tokens` و fallback ابزار در حالت `auto`).
- **مستحکم‌سازی استریم SSE و فراخوانی چندابزاری:** تشخیص خطاهای میانهٔ استریم و استریم‌های بریده‌شده/ناقص، حفظ هویت مستقل چند `tool_call` حتی بدون فیلد `index`، و پشتیبانی ایمن از `arguments` دیکشنری در پاسخ‌های استریم، غیر-استریم و `turn_executor.py`.
- **سانسور هدفمند اعتبارنامه‌ها و تله‌متری افزایشی:** حذف اعتبارنامه‌های URL و پروکسی از `usage.json` و تنظیمات خروجی، سانسور کلیدها و توکن‌ها در `journal.json` با حفظ کامل تاریخچهٔ مکالمه برای Crash Recovery، و افزودن فیلدهای `provider_category`، `sanitized_endpoint`، `telemetry_status` و `provider_error_counts` به `usage.json`.
- **۳۵ تست جدید قطعی با Mock HTTP/SSE Server (مجموع `255 passed`):** پوشش کامل سازگاری پروایدرها، حالت‌های لبهٔ SSE، مسیریابی پروکسی، امنیت/سانسور و سازگاری با `v1.4.8`، به‌همراه سند طراحی [مسیریابی ترکیبی نسخهٔ `v1.5.0`](docs/v1.5.0-hybrid-routing-design.md).
## تغییرات نسخه v1.4.8
- **افزایش صحت منطق استدلال و نمونه‌برداری Qwen4:** جلوگیری از ارسال هم‌زمان `reasoning_effort` و `reasoning_budget_tokens` روی موتورهای تأییدشدهٔ Strata Qwen4 با خطای شفاف پیش از درخواست HTTP، حذف خودکار پروفایل Thinking-mode هنگام `reasoning_effort="none"` (با حفظ `sampling_overrides` صریح کاربر)، و رد کردن مقادیر غیرمتناهی (`NaN`/`Infinity`) یا بولی در تنظیمات نمونه‌برداری.
- **تفکیک دقیق تشخیص `/metrics` (`unavailable` در برابر `unsupported`):** باقی ماندن قابلیت `metrics_json` در حالت `unknown` هنگام بازگشت صفحهٔ HTML از پروکسی Strata Desktop، بدنهٔ خالی، JSON نامعتبر یا خطای شبکه (تخصیص `unsupported` صرفاً به خطاهای قطعی غیر-HTML مانند `404`/`405`/`501`) به همراه ثبت فیلد تشخیصی پاک‌سازی‌شدهٔ `strata_metrics_fetch` در `usage.json` و گزارش نهایی.
- **ابزار مستقل و فقط‌خواندنی ثبت شواهد بنچمارک (`lapo.benchmark_capture`):** ابزار CLI بدون وابستگی خارجی برای نمونه‌برداری زمان‌دار از `nvidia-smi` (با گزارش صریح بیشینه/میانگین نمونه‌برداری‌شده)، ثبت متادیتای ایمن CLI استراتا، محاسبهٔ هش `SHA-256` خروجی‌ها و تفکیک کامل `operator_declared_mode` از `observed_runtime_mode`.
- **اعتبارسنج قطعی آرتیفکت‌های بنچمارک (`lapo.benchmark_artifacts`):** ابزار فقط‌خواندنی برای بررسی `usage.json`، ساختار HTML، بلوک JSON `importmap`، اسکریپت ماژول، تفکیک وابستگی‌های خارجی CDN از فایل‌های محلی، تطبیق هش `SHA-256` و چک اختیاری سینتکس `node --check` با تفکیک شفاف `missing_evidence` از `checks_failed` (`220 passed` در تست محلی).
## تغییرات نسخه v1.4.7
- **پشتیبانی دقیق `reasoning_effort` برای Qwen4 روی Strata `q4_lite` (`>= 0.1.77`):** تشخیص فقط‌خواندنی نسخهٔ مستقل موتور `q4_lite` از CLI استراتا و فعال‌سازی ارسال معتبر `reasoning_effort` (`none`/`low`/`medium`/`high`/`xhigh`) صرفاً برای مدل‌های Qwen4 تطبیق‌یافته روی استراتا، بدون شل کردن گاردها برای سایر مدل‌ها یا سرورهای دیگر.
- **پروفایل اختیاری نمونه‌برداری Thinking برای Qwen4 (GUI، CLI و Config):** افزودن `qwen4_sampling_profile` (فلگ‌های `--qwen4-sampling-profile` و `--temperature` و چک‌باکس **Qwen4 Thinking Sampling** در پنجرهٔ `SettingsDialog` با پیش‌فرض خاموش) بدون تغییر در پیش‌فرض `temperature=0.15` خود LAPO.
- **آرشیو خروجی‌های تاریخی بنچمارک Qwen4:** نگهداری فایل‌های خام `usage.json` و HTML خروجی فاز ۹ بدون ویرایش دستی در [`examples/qwen4-strata-benchmark/`](examples/qwen4-strata-benchmark/).
---
## بنچمارک ارکستریشن پایان‌به‌پایان LAPO (نسخه `v1.4.8`) — Qwen4 + Strata
> **این گزارش یک بنچمارک صرفاً مدلی برای Qwen4 نیست.** این آزمایش یک ارزیابی عملی و پایان‌به‌پایان است که نشان می‌دهد **LAPO** چگونه یک مدل محلی (`qwen4-35b-a3b-gsq-rco-iq3_xxs` روی Strata `0.2.29` / `q4_lite 0.1.77` CUDA) را به یک عامل مهندسی منظم تبدیل می‌کند تا یک پروژهٔ واقعی ۹ فازی (اپلیکیشن تعاملی گل سه‌بعدی PBR با Three.js + باندلر تک‌فایل PowerShell) را از طراحی معماری تا خروجی نهایی پیش ببرد.
### این بنچمارک چه چیزی دربارهٔ توانایی‌های LAPO نشان می‌دهد؟
در مجموعِ سه اجرای مستقل و خودکار ۹ فازی با تنظیمات کاملاً یکسان و تأییدشدهٔ LAPO (`temperature=1.0`، `seed=42`، `reasoning_effort="xhigh"`، `qwen4_sampling_profile=true`، کانتکست `512K` — آرشیوشده در فایل‌های پاک‌سازی‌شدهٔ [`project_settings.sanitized.json`](examples/qwen4-strata-benchmark/v1.4.8-three-config/run_a_baseline/project_settings.sanitized.json)):
| بُعد ارکستریشن | نتیجهٔ ثبت‌شده (مجموع A + B + C) | معنای عملی نتیجه |
| :--- | :--- | :--- |
| **اجرای کامل چندفازی** | **`27 / 27` فاز تکمیل‌شده** | هر ۳ اجرای مستقل تمام ۹ فاز را از `ARCHITECTURE.md` تا `bundle.ps1` با وضعیت `completed` به پایان رساندند |
| **هماهنگی درخواست و ابزارها** | **`581` درخواست مدل · `752` فراخوانی ابزار** | مدیریت، اجرا و ثبت کامل فراخوانی ابزارها، ویرایش فایل‌ها و چرخه‌های اعتبارسنجی توسط LAPO |
| **پایداری جلسات اجرا** | **`0` خطا · `0` Retry · `0` Compaction کامل** | بدون هیچ خطای ثبت‌شدهٔ جلسه یا نیاز به فشرده‌سازی اضطراری کل کانتکست در هر سه اجرا |
| **بهداشت تاریخچه (History Hygiene)** | **`3,995,686` کاراکتر فشرده‌سازی‌شده در تاریخچه** | پاک‌سازی پیوستهٔ تاریخچه در هر نوبت (`1,219,089` / `1,463,235` / `1,313,362` **کاراکتر**، نه توکن؛ جدا از شمارندهٔ `compaction_count=0`) |
| **گاردهای نظارتی حین اجرا** | **`5` مداخلهٔ Thought Watchdog (`2` / `3` / `0`)** | مهار سالم حلقه‌های تفکر طولانی بدون شکست خوردن یا توقف هیچ‌یک از سه اجرا |
| **شفافیت و ممیزی شواهد** | **۳ فایل `usage.json` + ۳ خروجی HTML آرشیوشده** | ثبت زمان‌بندی تک‌تک فازها، تنظیمات پاک‌سازی‌شده و هش‌های `SHA-256` قابل راستی‌آزمایی روی فایل‌های `LF` مخزن |
#### چرا مکانیزم Append-Only History Hygiene اهمیت کلیدی دارد؟
LAPO تاریخچهٔ خام مکالمه را کورکورانه دوباره به مدل نمی‌فرستد؛ در هر نوبت (از طریق `sanitize_assistant_message_with_metrics`):
- بلوک‌های استدلال (Reasoning) نوبت‌های قبلی را از نسخهٔ تاریخچه‌ای پیام‌ها حذف می‌کند.
- بدنهٔ حجیم فراخوانی‌های `write_file` را در تاریخچه با رسید وضعیت و خلاصهٔ نمادها جایگزین می‌کند، در حالی که فایل واقعی نوشته‌شده روی دیسک کاملاً دست‌نخورده می‌ماند.
- ساختار پیام‌های قبلی را به‌صورت **افزودنی (Append-Only)** و بدون تغییر نگه می‌دارد تا نرخ استفادهٔ مجدد از کش پیشوند (KV / Conversation Prefix Cache) در Strata در سطح بالای `93.99%` تا `95.57%` حفظ شود و نیازی به فشرده‌سازی کامل تاریخچه (`compaction_count = 0`) پیش نیاید.
*(نکتهٔ دقیق: عدد `3,995,686` بیانگر تعداد **کاراکترهای** حذف یا کوتاه‌شده از نسخهٔ تاریخچه‌ای مکالمه است و نباید آن را معادل توکن صرفه‌جویی‌شده دانست؛ همچنین `compaction_count = 0` شمارندهٔ فشرده‌سازی کامل اضطراری است و سازوکاری جدا از History Hygiene دارد.)*
#### مرز انتساب نتایج: سهم LAPO در برابر کل زنجیرهٔ اجرا
| شاخص / دستاورد | عامل اصلی |
| :--- | :--- |
| **اجرای فازبندی‌شده، مدیریت وضعیت پروژه، لاگ‌ها و حسابداری خروجی** | **LAPO** |
| **مکانیزم Append-Only History Hygiene و گارد Thought Watchdog** | **LAPO** |
| **توالی فراخوانی ابزارها، ویرایش‌ها و چرخهٔ رفع اشکال** | **LAPO + مدل** |
| **استفادهٔ مجدد از کش KV (`93.99%` تا `95.57%`)** | **عمدتاً Strata + ساختار Append-Only تاریخچه در LAPO** |
| **نرخ گذردهی پایان‌به‌پایان (`tok/s`)** | **مدل + Strata + تنظیمات + کل چرخهٔ اجرا** |
| **کیفیت کد تولیدی و ظاهر سه‌بعدی نهایی** | **مدل + پرامپت‌ها + موتور استنتاج + فرآیند ارکستریشن** |
> **شفاف‌سازی دامنهٔ نتیجه:** این اعداد عملکرد سیستم ترکیبی **LAPO + Qwen4 + Strata** را روی این پروژه نشان می‌دهند و سهم علّی مستقل LAPO را از مدل یا موتور استنتاج جدا نمی‌کنند.
---
### مقایسهٔ عملکرد پیکربندی‌ها (`A / B / C` — نمونهٔ `N=1`)
جزئیات کامل روش‌شناسی، زمان‌بندی تک‌تک فازها، هش‌های `SHA-256` تطبیق‌یافته با فایل‌های `LF` مخزن، یادداشت‌های بررسی بصری مرورگر و محدودیت‌های شواهد در **[`examples/qwen4-strata-benchmark/v1.4.8-three-config/REPORT.md`](examples/qwen4-strata-benchmark/v1.4.8-three-config/REPORT.md)** منتشر شده است.
| شاخص | Run A — خط مبنای موردنظر (`Loop: Off*`, `Drafting: Auto / MTP Auto`) | Run B — لوپ موردنظر (`Loop: 2 Steps On`, `Drafting: Off / MTP Auto`) | Run C — DFlash2 موردنظر (`Loop: Off`, `Drafting: DFlash2`) |
| :--- | :--- | :--- | :--- |
| **مدت زمان کل دیواری (۹ فاز)** | `105.97 min` (`6,358.41 s`) | `214.27 min` (`12,855.91 s`) | `97.25 min` (`5,834.86 s`) |
| **نرخ گذردهی پایان‌به‌پایان** (`completion_tokens / elapsed_seconds`) | `59.01 tok/s` | `36.29 tok/s` | `73.73 tok/s` |
| **توکن خروجی (تفکر)** | `375,216` (`278,060` تخمینی = `74.11%`) | `466,494` (`356,857` تخمینی = `76.50%`) | `430,221` (`294,764` دقیق = `68.51%`) |
| **درخواست API / فراخوانی ابزار** | `153` / `192` | `209` / `265` | `219` / `295` |
| **استفادهٔ مجدد از کش KV** | `93.99%` (`5,828,112 / 6,200,692`) | `95.49%` (`7,213,896 / 7,554,294`) | `95.57%` (`8,244,450 / 8,626,979`) |
| **کاراکتر فشرده‌شدهٔ تاریخچه (Hygiene)** | `1,219,089` | `1,463,235` | `1,313,362` |
| **خطا / Retry / Compaction / Watchdog** | `0` / `0` / `0` / `2` | `0` / `0` / `0` / `3` | `0` / `0` / `0` / `0` |
| **تله‌متری سخت‌افزاری و `/metrics`** | `unavailable` | `unavailable` | `unavailable` |
| **خروجی‌های آرشیوشده (Git LF)** | [HTML](examples/qwen4-strata-benchmark/v1.4.8-three-config/run_a_baseline/realistic-3d-flower.html) (`97.86 KB`) · [usage.json](examples/qwen4-strata-benchmark/v1.4.8-three-config/run_a_baseline/usage.json) · [تنظیمات](examples/qwen4-strata-benchmark/v1.4.8-three-config/run_a_baseline/project_settings.sanitized.json) | [HTML](examples/qwen4-strata-benchmark/v1.4.8-three-config/run_b_loop2step/realistic-3d-flower.html) (`105.35 KB`) · [usage.json](examples/qwen4-strata-benchmark/v1.4.8-three-config/run_b_loop2step/usage.json) · [تنظیمات](examples/qwen4-strata-benchmark/v1.4.8-three-config/run_b_loop2step/project_settings.sanitized.json) | [HTML](examples/qwen4-strata-benchmark/v1.4.8-three-config/run_c_dflash2/realistic-3d-flower.html) (`113.16 KB`) · [usage.json](examples/qwen4-strata-benchmark/v1.4.8-three-config/run_c_dflash2/usage.json) · [تنظیمات](examples/qwen4-strata-benchmark/v1.4.8-three-config/run_c_dflash2/project_settings.sanitized.json) |
- **A در برابر B (مقایسه بر اساس پیکربندی موردنظر برای Loop):** در پیکربندی موردنظر Loop دوگامی، نرخ گذردهی پایان‌به‌پایان `-38.51%` کمتر (`59.01 -> 36.29 tok/s`) و زمان کل `+102.19%` (`2.02x`) طولانی‌تر بود (در کنار `+24.33%` توکن خروجی بیشتر و `+38.02%` فراخوانی ابزار بیشتر). *(با لحاظ ابهام Loop در Run A)*
- **A در برابر C (مقایسه بر اساس پیکربندی موردنظر برای DFlash2):** در پیکربندی موردنظر DFlash2، نرخ گذردهی پایان‌به‌پایان `+24.95%` بیشتر (`59.01 -> 73.73 tok/s`، `1.25x`) بود و با وجود `+14.66%` توکن خروجی بیشتر و `+53.65%` فراخوانی ابزار بیشتر، زمان کل `-8.23%` (`-8.73 min`) کمتر شد و `0` بار به Thought Watchdog برخورد کرد. *(با لحاظ ابهام Run A)*
- **B در برابر C (مقایسهٔ دو ترکیب پیکربندی کامل):** تغییر از Run B (`Loop On`) به Run C (`Loop Off + DFlash2`) زمان کل را `-54.61%` (`2.20x` سریع‌تر) و نرخ گذردهی را `+103.20%` (`2.03x`) بهبود داد. چون هم‌زمان دو متغیر (Loop و Drafting) تغییر کرده‌اند، این نتیجه مقایسهٔ دو ترکیب کامل است و نباید تمام آن را به DFlash2 نسبت داد.
- **محدودیت‌های شواهد و نکتهٔ Run A (`*`):** نمونهٔ `N=1`؛ ابزار `lapo.benchmark_capture` در این اجراها فعال نبود (تله‌متری ماشینی GPU در دسترس نیست)؛ اندپوینت `/metrics` استراتا صفحهٔ HTML برگردانده (`strata_metrics_fetch.reason="html_proxy_response"`). در **Run A** پنل بالای Strata Desktop گزینهٔ `LOOP (2 STEPS): Off` اما پنل پایین `Loop (2 steps): On` نمایش می‌داد (اسکرین‌شات‌های UI به‌صورت محلی بررسی شده و در مخزن آرشیو نشده‌اند)؛ بنابراین مقایسه‌های A در برابر B و A در برابر C بر اساس پیکربندی موردنظر اپراتور هستند و نه اثبات قطعی جداسازی علّی. نرخ `tok/s` گذردهی پایان‌به‌پایان کل جلسه است و نه سرعت مستقیم Decode موتور.
---
## بنچمارک تاریخی (`v1.4.7`، نمونهٔ `N=1` با پیکربندی اعلام‌شده توسط اپراتور): Qwen4 روی Strata 0.2.29
دو اجرای خودکار روی پروژهٔ ۹ فازی ساخت اپلیکیشن تعاملی گل سه‌بعدی PBR با Three.js و اسکریپت باندلر تک‌فایل (`realistic-3d-flower.html`) روی سخت‌افزار و تنظیمات یکسان LAPO ثبت شدند:
- **تعداد نمونه و دامنه:** `N=1` به ازای هر پیکربندی (مقایسهٔ تک‌اجرا؛ فاقد ادعای معناداری آماری چندباره).
- **سخت‌افزار:** NVIDIA GeForce RTX 4070 (12 GB VRAM)، پردازنده Intel Core i5-13600K، رم 32 GB.
- **موتور و مدل:** Strata App `0.2.29` / Control `0.1.78` / Engine `q4_lite 0.1.77` (`cuda`)، مدل `qwen4-35b-a3b-gsq-rco-iq3_xxs` با کانتکست `512K`.
- **تنظیمات یکسان LAPO:** `reasoning_effort="xhigh"`، `temperature=1.0`، `seed=42`، `qwen4_sampling_profile=true`، `max_gen_tokens=65536`، `thought_watchdog_max_chars=131072` ([نمونه JSON پاک‌سازی‌شده](examples/qwen4-strata-benchmark/lapo_qwen4_xhigh_preset.json)).
- **شفاف‌سازی تله‌متری حالت اجرا:** به‌دلیل بازگشت صفحهٔ HTML از پروکسی `/metrics` در Strata Desktop، مقدار `observed_runtime_mode` در این دو اجرا **در دسترس نبود** (`strata_telemetry_delta: null`). بنابراین برچسب‌های `Loop (2 steps)` و `DFlash2` بیانگر **پیکربندی اعلام‌شده توسط اپراتور (`operator-declared`)** هستند و نه تله‌متری مستقل موتور.
| شاخص | Run B — پیکربندی اعلام‌شده `Loop (2 steps): On`، `Drafting: Off (MTP auto)` (`N=1`) | Run C — پیکربندی اعلام‌شده `Drafting: DFlash2`، `Loop: Off` (`N=1`) | توضیح / تعریف دقیق |
| :--- | :--- | :--- | :--- |
| **مدت زمان کل دیواری (۹ فاز)** | `126.5 min` (`7587.84 s`) | `89.7 min` (`5381.88 s`) | `36.8` دقیقه کمتر (`-29.1%` / `1.41x` سریع‌تر) |
| **نرخ گذردهی پایان‌به‌پایان خروجی** | `~65.6 tok/s` | `~102.2 tok/s` | حاصل تقسیم `completion_tokens / elapsed_seconds` در کل جلسه (شامل زمان ابزارها؛ **نه** سرعت مستقیم Decode موتور) |
| **درخواست API / فراخوانی ابزار** | `236` / `306` | `187` / `236` | شمارنده‌های ثبت‌شدهٔ جلسه در LAPO |
| **توکن خروجی (تفکر / غیرتفکر)** | `497,464` (`367,320` دقیق = `73.84%` / `130,144`) | `550,024` (`425,421` تخمینی = `77.35%` / `124,603`) | توکن تفکر داخل `completion_tokens` لحاظ شده است |
| **استفادهٔ مجدد از کش KV** | `95.86%` (`9,884,185 / 10,310,601`) | `94.63%` (`7,309,285 / 7,724,258`) | نسبت `prompt_tokens_reused / prompt_tokens` |
| **خطا / Retry / Compaction در جلسهٔ LAPO** | `0` / `0` / `0` | `0` / `0` / `0` | صرفاً شمارنده‌های جلسه (تضمین‌کنندهٔ بی‌نقصی بصری یا مرورگر نیست) |
| **فعال‌شدن Thought Watchdog** | `0` بار | `2` بار (بازیابی سالم) | بدون ثبت خطای جلسه |
| **دما و توان GPU (ثبت ماشینی)** | `ثبت‌نشده` (`Not captured`) | `ثبت‌نشده` (`Not captured`) | مقدار `system_hardware_snapshot` در `usage.json` نسخهٔ `v1.4.7` برابر `null` است؛ برای اجراهای جدید از `lapo.benchmark_capture` استفاده کنید |
| **خروجی‌های خام آرشیوشده** | [`run_b_loop2step/realistic-3d-flower.html`](examples/qwen4-strata-benchmark/run_b_loop2step/realistic-3d-flower.html) (`102.7 KB`، [usage.json](examples/qwen4-strata-benchmark/run_b_loop2step/usage.json)) | [`run_c_dflash2/realistic-3d-flower.html`](examples/qwen4-strata-benchmark/run_c_dflash2/realistic-3d-flower.html) (`108.5 KB`، [usage.json](examples/qwen4-strata-benchmark/run_c_dflash2/usage.json)) | بدون ویرایش دستی؛ Three.js را از CDN خارجی `unpkg.com` بارگذاری می‌کند (کاملاً آفلاین نیست) |
> **نتیجهٔ اعتبارسنجی آرتیفکت‌ها و نکات مهم:** اجرای `python -m lapo.benchmark_artifacts validate --run-dir <dir> --expected-phases 9 --check-js-syntax` روی هر دو پوشه وضعیت `passed_with_missing_evidence` (`Passed: 8 | Failed: 0 | Missing Evidence: 4`) برمی‌گرداند؛ یعنی ساختار HTML، بلوک `importmap`، اسکریپت ماژول و سینتکس JS با `node --check` (صرفاً سینتکس، نه اجرای واقعی WebGL در مرورگر) تأیید شده، اما وابستگی CDN خارجی `unpkg.com` و نبود فایل‌های تله‌متری/سخت‌افزاری در نسخهٔ `v1.4.7` صریحاً گزارش می‌شود. در بررسی بصری دستی، در **Run B** دکمهٔ بستن پنل داخل `#ui-panel` قرار داشت (رفرش صفحه آن را برمی‌گرداند) و چند شبنم داخل گلبرگ افتاده بود، در حالی که در **Run C** دکمهٔ `#toggle-ui` بیرون پنل و بدون ایراد بصری مشهود بود.
### ثبت و اعتبارسنجی شواهد بنچمارک (نسخهٔ v1.4.8 به بعد)
</div>
```powershell
# Windows (PowerShell) — شروع نمونه‌برداری فقط‌خواندنی هم‌زمان با اجرا (توقف با Ctrl+C)
python -m lapo.benchmark_capture `
  --output-dir .\benchmark-evidence\run_c_dflash2 `
  --label run_c_dflash2 `
  --model-id qwen4-35b-a3b-gsq-rco-iq3_xxs `
  --declared-loop-mode off `
  --declared-drafting-mode dflash2 `
  --interval-seconds 1
```
```bash
# Linux — دستور معادل نمونه‌برداری فقط‌خواندنی
python3 -m lapo.benchmark_capture \
  --output-dir ./benchmark-evidence/run_c_dflash2 \
  --label run_c_dflash2 \
  --model-id qwen4-35b-a3b-gsq-rco-iq3_xxs \
  --declared-loop-mode off \
  --declared-drafting-mode dflash2 \
  --interval-seconds 1
# اتصال فیلدهای مجاز usage.json و محاسبه هش SHA-256، سپس اعتبارسنجی
python3 -m lapo.benchmark_capture --finalize-only --output-dir ./benchmark-evidence/run_c_dflash2 --label run_c_dflash2 --usage-json ./workspace/.orchestrator/usage.json --artifact ./workspace/realistic-3d-flower.html
python3 -m lapo.benchmark_artifacts validate --run-dir examples/qwen4-strata-benchmark/run_c_dflash2 --expected-phases 9 --check-js-syntax
```
<div dir="rtl">
## تغییرات نسخه v1.4.6
- **سازگاری کامل و تست‌های Regression برای Strata 0.2.29:** افزودن تست‌های جامع برای تفکیک نسخهٔ مؤلفه‌ها (`app: 0.2.29`، `control: 0.1.77` و نسخهٔ مستقل هر موتور از جمله `0.1.77` با `mtp`/`dflash2` و `0.1.72` / `hotrod_qwen`)، شناسه‌های مدل Custom تا ۱۲۸ کاراکتر، پاسخ‌های دارای Code Fence بلافاصله پس از `</think>` و مسیر Fallback مربوط به `stream_options={"include_usage": True}`.
- **پشتیبانی اختیاری از `seed` (`RuntimeConfig`، CLI `--seed` و پنجرهٔ Settings):** ارسال شرطی `seed` در payload فقط هنگام تعیین توسط کاربر (بدون تحمیل به سایر سرورهای OpenAI-compatible) در کنار `temperature=0.15` صریح جهت تکرارپذیری Tool Calling.
- **راهنمای Regex در `search_text`:** در صورت صفر شدن نتیجهٔ جستجوی literal روی الگوهای شبه‌Regex، راهنمای کوتاه `is_regex=true` برگردانده می‌شود (با حفظ کامل ثبات پیشوند KV Cache و منطق تله‌متری نسخهٔ `1.4.5`).
- **نکات عملیاتی Strata 0.2.29:** در زمان فعال بودن تولید پاسخ روی GPUهای NVIDIA از ارسال هم‌زمان درخواست Vision از کلاینت دیگر روی همان موتور پرهیز کنید؛ همچنین اگر Strata حین پاسخ‌گویی Crash یا Force Close شد، پیش از تلاش مجدد برای آپدیت، یک بار Strata را Restart کرده و یک پیام ساده ارسال کنید.
## تغییرات نسخه v1.4.5
- **دقت محاسبات تله‌متری و ایمنی کانترهای ناموجود:** بازنویسی `_counter_delta_opt` به‌طوری که نبودن مقدار پایه هرگز به `0` تبدیل نشود و کاهش کانتر به `0` محدود نگردد، ضمن حفظ دلتای معتبر `0 -> 0` و تفکیک نبودن هر کانتر از سایر کانترها.
- **مدیریت دقیق Epoch (`matched` / `reset` / `unknown`):** نرمال‌سازی `strata_metrics_start`، جلوگیری از تطابق کاذب `None == None` هنگام نبودن `since` و جلوگیری از محاسبهٔ دلتا پس از ریست با پایهٔ خالی.
- **گزارش دقیق وضعیت تله‌متری و حفظ `hit_rate = 0.0`:** حفظ مقدار معتبر `0.0` برای `hit_rate` و خواندن `experts_total` نرمال‌شده در گزارش نهایی، اعلام وضعیت `complete` فقط در صورت وجود دلتاهای اصلی و دادهٔ سخت‌افزاری، و ثبت هشدار شفاف در گزارش برای حالت `epoch_status=unknown`.
## تغییرات نسخه v1.4.4
- **بازرسی قابلیت‌محور Strata و آمادگی Qwen4:** تشخیص سه‌حالتهٔ قابلیت‌های زمان اجرا (`supported` / `unsupported` / `unknown`) با ثبت منبع هر ادعا، گزارش تفکیک‌شدهٔ نسخهٔ اجزا (`app`، `control`، `engine`، `service`)، تطبیق دقیق مدل انتخاب‌شده و بررسی آمادگی واقعی API برای Qwen4 بدون هاردکد کردن سقف کانتکست.
- **کنترل‌های اختیاری استدلال در سطح پروژه و هر فاز:** پشتیبانی اعتبارسنجی‌شده و گیت‌شدهٔ `reasoning_effort` و `reasoning_budget_tokens` (حفظ صریح `0` و عدم ارسال `inherit`) در تنظیمات پروژه، ویرایشگر فازها، رابط گرافیکی و CLI (`--reasoning-effort` و `--reasoning-budget-tokens`).
- **نرمال‌سازی متریک‌های HotRod `looper.v2` و تله‌متری مرحله‌ای:** پارس ایمن JSON اندپوینت `/metrics`، ثبت کم‌سربار تله‌متری شروع و پایان هر فاز (`phase_engine_telemetry`) با تشخیص ریست `since`، افزودن بخش `Inference Engine & Resource Summary` در گزارش نهایی و رعایت کامل حریم خصوصی.
- **شفاف‌سازی `LAPO Execution Profile` و اسکن فقط‌خواندنی فایل‌های مدل:** شفاف‌سازی اینکه پروفایل‌های LAPO فقط بودجه و محافظ‌های سمت LAPO را تنظیم می‌کنند (با حفظ `STRATA_HOTROD_PROFILES` به‌عنوان alias و هشدار هنگام بزرگ‌تر بودن کانتکست پروفایل از ظرفیت سرور) به‌همراه ابزار تشخیصی فقط‌خواندنی `Inspect Model Files...` و دستور `lapo scan-model`.
## تغییرات نسخه v1.4.3

- **اتصال کامل `write_compaction_min_chars` به Desktop GUI و Hot-Reload:** افزودن فیلد `Write Compact Min` در `SettingsDialog`، حفظ مقدار سفارشی در مسیرهای بارگذاری/ذخیره/Export در `window_config_helpers.py` و پشتیبانی از تغییر زنده حین اجرا در `apply_live_settings`.
- **اعتبارسنجی دقیق پارامتر `content` در `append_file`:** جایگزینی تبدیل سادهٔ رشته‌ای با `_validate_required_str_param(..., allow_empty=True)` تا ورودی‌های خالی، `null` یا غیررشته‌ای به‌جای نوشتن `'None'` خطای استاندارد JSON برگردانند.
- **راه‌اندازی GitHub Actions CI و تست مرز ۴۰۰۰/۴۰۰۱:** افزودن `.github/workflows/ci.yml` (اجرای خودکار `pytest -q` روی پایتون ۳.۱۰ تا ۳.۱۲ در لینوکس و ویندوز + تست ساخت و نصب آزمایشی `.whl`) همراه با تست‌های رگرسیون `tests/test_v143_improvements.py` (`157 passed`).
- **شامل تمام بهبودهای v1.4.2 و v1.4.1:** آستانه مستقل Write Compaction، مسیرهای یکدست `read_paths` در Skillها، اعتبارسنجی ساختاریافته پارامترها، رسیدهای دقیق `WRITE STATUS: PENDING / SUCCESS` و بررسی fingerprint پس از سبز شدن تست‌ها.

---

## شروع سریع

### ۱. نصب از سورس

</div>

```bash
git clone https://github.com/Kingphoenix666/LAPO.git
cd LAPO---Local-Ai-Project-Orchestrator
pip install -e .
```

<div dir="rtl">

یا فایل `.whl` آماده را مستقیماً از بخش [GitHub Releases](https://github.com/Kingphoenix666/LAPO/releases/tag/v1.5.0) دریافت و نصب کنید.

### ۲. اجرای LAPO

</div>

```bash
lapo   # lapo_app:main
```

<div dir="rtl">

### ۳. اجرای تست‌های واحد

</div>

```bash
pytest -q
```

<div dir="rtl">

---

## تنظیمات کلیدی اجرا (`RuntimeConfig`)

| پارامتر | پیش‌فرض | کاربرد |
| :--- | :--- | :--- |
| `context_setting` | `"auto"` | تشخیص خودکار سقف کانتکست موتور یا تعیین دستی (`64K`، `256K`، `512K`). |
| `compaction_threshold_pct` | `0.75` | فعال‌سازی Compaction کلی مکالمه هنگام رسیدن به ۷۵٪ سقف کانتکست. |
| `write_compaction_min_chars` | `4000` | حداقل طول محتوای فایل نوشته‌شده برای خلاصه‌سازی در تاریخچه (قابل تنظیم در GUI و CLI و قابل Hot-Reload). |
| `large_file_rewrite_min_bytes` / `min_lines` | `15360` / `300` | آستانه محافظت از فایل‌های بزرگ در برابر بازنویسی کامل و هدایت به `multi_patch_file`. |
| `max_same_file_edits` / `max_read_probe_streak` | `4` / `6` | آستانه فعال‌سازی گاردهای Anti-Thrashing و Read/Probe Stall. |
| `terminal.profile` | `"restricted"` | پروفایل امنیتی ترمینال: `restricted`، `approved_full_access` یا `trusted_full_access`. |
| `terminal.locked_file_policy` | `"auto_restore"` | رفتار در برابر تغییر فایل قفل‌شده حین اجرای دستور ترمینال (`auto_restore`، `warn_only`، `quarantine`). |
| `backup.periodic_interval_value` | `30` دقیقه | بازه زمانی تهیه اسنپ‌شات دوره‌ای در کنار بکاپ اجباری پایان هر فاز. |
| `primary_proxy` / `fallback_proxy` | `None` | تست TCP و سوئیچ خودکار پروکسی برای زیرفرآیندها با دور زدن خودکار آدرس‌های محلی و LAN. |

---

## ساختار پوشه وضعیت پروژه

</div>

```text
<workspace>/
└── .orchestrator/
    ├── project_settings.json       # تنظیمات پروژه (بدون کلید API)
    ├── phase_execution_plan.json   # برنامه فازها، دستورات تست و وضعیت
    ├── locks.json                  # فهرست فایل‌های قفل‌شده هر فاز
    ├── journal.json                # تاریخچه قابل ادامه (Resume)
    ├── state.json                  # نقطه توقف و فاز فعال
    ├── usage.json                  # آمار مصرف توکن و صرفه‌جویی Compaction
    ├── backups/                    # بکاپ خودکار پیش از هر ویرایش فایل
    ├── logs/                       # خروجی بلند دستورات ترمینال
    └── reports/                    # گزارش‌ها و خروجی‌های اعتبارسنجی
```

<div dir="rtl">

---

## سازگاری با سرورهای مدل محلی

LAPO با هر سرور سازگار با **`/v1/chat/completions`** کار می‌کند؛ از جمله **Strata Engine**، **llama.cpp server**، **Ollama** و **LM Studio**.

---

<!-- LAPO_FA_V150_LAYA_START -->
## لایه نظارت Laya (نسخه v1.5.0)
نسخهٔ `v1.5.0` یک سایدکار اختیاری و محلی (**Laya / Vega-U**) اضافه می‌کند که روی CPU و کنار مدل اصلی Qwen4 تصمیم‌های ساختاریافتهٔ پیچیدگی تسک و ارزیابی دستورات PowerShell را ارائه می‌دهد، بدون اینکه تغییری در هستهٔ Strata لازم باشد.
### مرز مسئولیت‌ها
- **Qwen4 (مدل اصلی):** مسئول استدلال، کدنویسی، دیباگ و اعمال تغییرات پروژه روی GPU باقی می‌ماند.
- **Laya (موتور تصمیم‌گیر نظارتی):** در محیط مجازی ایزوله (`.venv_laya`) روی CPU اجرا می‌شود و جایگزین Qwen4 یا تولیدکننده/تأییدکنندهٔ کد نیست.
- **LAPO (ارکستراتور و مرجع سیاست ایمنی):** کنترل فازها، قفل‌گذاری فایل‌ها، گیت‌های تأیید، بکاپ/بازگشت و اجرای سیاست‌های ایمنی قطعی همچنان بر عهدهٔ LAPO است.
### حالت‌های نظارت و نصب ایزوله
- **`disabled` (پیش‌فرض):** کاملاً خاموش؛ هیچ سایدکاری اجرا نمی‌شود.
- **`shadow`:** فقط مشاهده و ثبت لاگ در `.orchestrator/logs/laya_supervision.jsonl`؛ بدون تغییر در `reasoning_effort` و بدون مسدودسازی.
- **`active`:** اعمال سیاست‌های انتخابی (تنظیم پویای `reasoning_effort` و/یا نظارت PowerShell). مسدودسازی سخت دستورات مخرب (`block_destructive`) به‌طور پیش‌فرض **خاموش (`false`)** است.
<div dir="ltr">
```powershell
# 1. ساخت محیط مجازی ایزوله Python 3.11 برای سایدکار Laya
py -3.11 -m venv .venv_laya
# 2. نصب وابستگی‌های CPU (محیط تست‌شده: Python 3.11.9, laya 0.6.0, vegaml 0.20.8, torch 2.15.0+cpu, transformers 5.27.1)
.\.venv_laya\Scripts\pip.exe install -r tools\laya_sidecar\requirements.txt
# 3. اجرا از GUI (Settings -> Laya Supervision -> Auto-Detect -> Apply & Save)
py -3.11 -m lapo.cli gui
```
</div>
> **نکتهٔ بسته‌بندی (Wheel در برابر Sidecar):** فایل‌های `.whl` (`303.5 KB`) و `.tar.gz` شامل هستهٔ LAPO، رابط کاربری و کلاینت `lapo/supervision` هستند، اما برای سبک ماندن بستهٔ اصلی، پوشهٔ `tools/laya_sidecar/` (~۱۶ مگابایت وزن‌های کالیبراسیون) داخل Wheel قرار نگرفته است. برای اجرای سایدکار محلی Laya، از سورس مخزن یا فایل همراه `laya-sidecar-v1.5.0.zip` در صفحهٔ Release استفاده کنید.
### آزمایش‌های قبلی با بار کاری مشخص (تکمیلی)
- **آزمایش Flower (مقایسهٔ کنترل‌شدهٔ ۹ فازی، `N=1`):** در یک اجرای داخلی روی `qwen4-35b-a3b-gsq-rco-iq3_xxs` (Strata `0.1.79`)، حالت Active زمان کل را **۶۳.۵٪** (`8,376s -> 3,061s`)، توکن‌های استدلال را **۹۲.۷٪** (`421,611 -> 30,801`) و توکن‌های خروجی را **۷۵.۷٪** (`559,135 -> 136,096`) با **۰** هشدار واچ‌داگ کاهش داد. این نتایج مختص همین بار کاری (`N=1`) هستند و تضمین عمومی محسوب نمی‌شوند.
- **آزمایش OpsDesk (پروژهٔ مستقل ۹ فازی در حالت Active):** هر ۹ فاز در `2,310.6s` با `0` خطا/Retry/Watchdog، سربار واقعی سایدکار فقط **`95.74s` (`4.1%` زمان کل)** و **۸۶/۸۶ تست واحد و قرارداد ایستای Node.js** پاس شدند. **محدودیت مهم:** تست تعاملی مرورگر پاس **نشده است** (عملکرد دکمهٔ `New Incident` در تست دستی کار نکرد، خروجی CSV مرورگر تأیید نشده و یک باگ شناخته‌شدهٔ عدم تطابق حروف در تاریخ CSV وجود دارد).
---
## نقشه راه (نسخه‌های آینده)
قابلیت‌های زیر برای نسخه‌های پس از `v1.5.0` در دست برنامه‌ریزی هستند (**هنوز در `v1.5.0` پیاده‌سازی نشده‌اند**):
- **پشتیبانی از MCP Server (قابلیت آینده):** ارائهٔ وضعیت فازها، قفل فایل‌ها، گزارش‌ها و ابزارهای اعتبارسنجی LAPO از طریق پروتکل استاندارد **Model Context Protocol (MCP)** به Agentهای خارجی و IDEها در یک معماری چهارلایه:
  - **Qwen4** به‌عنوان Executor (مدل اصلی اجرا و کدنویسی)
  - **Laya** به‌عنوان Supervisor (موتور تصمیم‌گیر نظارتی)
  - **LAPO** به‌عنوان Orchestrator و Policy Authority (کنترل فاز، قفل‌گذاری و سیاست ایمنی)
  - **MCP Server** به‌عنوان درگاه استاندارد تعامل Agentهای خارجی با LAPO
- **گسترش کالیبراسیون Laya و تکرارپذیری بنچمارک‌ها (`N>1`)**
- **تست‌های خودکار E2E مرورگر (Playwright)** برای وب‌اپلیکیشن‌های تولیدشده
<!-- LAPO_FA_V150_LAYA_END -->

</div>
