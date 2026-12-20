# راهنمای کامل بررسی چندعاملی و کنترل اختیارات (Multi-Agent Review) — LAPO v1.6.0

> **مخاطب:** توسعه‌دهندگان و کاربران LAPO که می‌خواهند از سیستم نظارت چندمدلی (Multi-Agent Supervision) استفاده کنند.  
> **محتوا:** توضیح کامل تمام تنظیمات تب **Multi-Agent Review** در پنجره `LAPO Settings`، دکمه‌های پنل اصلی، ذخیره امن کلیدها در Vault و ۴ سناریوی عملی و آماده اجرا.

---

## ۱. سیستم بررسی چندعاملی چطور کار می‌کند؟

در نسخه ۱.۶.۰، مدل‌های **ناظر (Observers)** — چه از طریق اتصال خارجی MCP و چه از طریق API داخلی LAPO — تغییرات کدِ مدلِ اجراکننده (**Executor**) را بررسی می‌کنند، بدون اینکه کوچک‌ترین دسترسی به نوشتن فایل یا اجرای دستور در ترمینال داشته باشند.

چرخه‌ی کار به این صورت است:
1. **ثبت تغییر در ژورنال (`ActivityJournal`):** هر زمان Executor فایلی را تغییر دهد یا بنویسد، LAPO یک نسخه ثابت، هش SHA-256 و Diff آن را در پوشه State (خارج از سورس پروژه) ثبت می‌کند.
2. **بررسی مستقل اولیه (Stage A — Independent-First):** هر ناظرِ الزامی، دقیقاً همان شواهد ثابت را به‌صورت کاملاً مستقل بررسی می‌کند. تا زمانی که همه ناظرهای الزامی کارشان تمام نشود، هیچ ناظری یافته‌های دیگری را نمی‌بیند (برای جلوگیری از هم‌رنگی و خطای گروهی).
3. **بررسی متقابل (Stage B — Cross-Review):** پس از اتمام Stage A، اتاق بررسی (`ReviewRoom`) باز می‌شود تا ناظرها یافته‌های هم را تایید، تکمیل یا رد کنند.
4. **داوری (`FindingArbiter`):** LAPO یافته‌های تکراری را ادغام می‌کند، اختلاف نظر بین مدل‌ها را مشخص می‌کند (`conflict`)، مطمئن می‌شود فایل از زمان بررسی تغییر نکرده باشد (جلوگیری از شواهد قدیمی/Stale)، و بر اساس **Authority Mode** تصمیم می‌گیرد.
5. **تحویل امن (`ReviewLiveRequestBridge`):** در صورت تایید سیاست یا تایید دستی شما، حداکثر **یک** درخواست اصلاح ساختاریافته در نقطه امن به Executor تحویل داده می‌شود. ناظرها هرگز مستقیماً کد را تغییر نمی‌دهند.

> **نکته:** این سیستم کاملاً مستقل از **Laya Supervision** است (Laya برای مسیریابی و کنترل تلاش استدلال محلی است و هیچ ارتباط کدی با بخش Review ندارد).

---

## ۲. راهنمای کامل تنظیمات (`LAPO Settings -> Multi-Agent Review`)

تمام این تنظیمات در فایل زیر (خارج از پروژه) ذخیره می‌شوند:
```text
<LAPO State Dir>/review_policy.json
```
کلیدهای API و توکن‌ها **هرگز** در این فایل ذخیره نمی‌شوند و فقط در گاوصندوق رمزنگاری‌شده‌ی LAPO (`<LAPO_DATA_DIR>/credentials/vault.json` با رمزنگاری DPAPI در ویندوز) نگهداری می‌شوند.

---

### الف) بخش Authority, Delivery & Phase Review Gate

#### ۱. حالت اختیارات (`Authority Mode`)
تعیین می‌کند **چه کسی** اجازه دارد یافته‌های ناظرها را به یک درخواست اصلاح (Live Request) برای Executor تبدیل کند:

| حالت | عملکرد | مناسب برای |
|---|---|---|
| `user_only` *(پیش‌فرض)* | ناظرها یافته‌ها را ثبت می‌کنند و پیشنهادها ساخته می‌شوند، اما **هیچ چیز خودکار ارسال نمی‌شود**. فقط با کلیک دستی شما روی **Approve Selected** ارسال می‌شود. | حداکثر امنیت و شروع کار. |
| `manual_approval` | مشابه حالت امن بالا؛ هر پیشنهاد به‌صورت صریح منتظر تایید یا رد دستی شما در GUI یا CLI می‌ماند. | کار روزمره زمانی که کنترل کامل روی اصلاحات می‌خواهید. |
| `single_owner` | فقط یافته‌های **Primary Owner** (مثلاً `observer:gpt`) می‌توانند به‌صورت خودکار برای Executor ارسال شوند. بقیه ناظرها جنبه مشورتی دارند. | وقتی یک مدل را به عنوان سرپرست اصلی قبول دارید. |
| `primary_with_fallback` | اولویت با **Primary Owner** است؛ اگر در دسترس نبود یا یافته‌ای نداشت، **Fallback Owner** (مثلاً `observer:gemini`) جایگزین می‌شود. | پایداری بالا هنگام کار با دو سرویس‌دهنده API. |
| `consensus` | فقط زمانی اصلاح به‌صورت خودکار ارسال می‌شود که **چند ناظر روی یک مشکل هم‌نظر باشند** و هیچ ناظری مخالفت نکند. در صورت اختلاف نظر، موضوع به شما ارجاع داده می‌شود (`needs_user_decision`). | کاهش خطاهای کاذب (False Positive) با ۲ مدل یا بیشتر. |
| `coordinator_only` | فقط یک عامل هماهنگ‌کننده/ادمین مجاز به تایید خودکار است. | خطوط لوله (Pipeline) سفارشی. |
| `disabled` | ارسال درخواست از سمت ناظرها کاملاً غیرفعال است (ناظرها فقط خواندنی و گزارش‌دهنده باقی می‌مانند). | ممیزی صرفاً خواندنی. |

---

#### ۲. سیاست تحویل (`Delivery`)
تعیین می‌کند یک درخواست تاییدشده **چه زمانی** به Executor تحویل داده شود:

| مقدار | زمان تحویل به Executor |
|---|---|
| `safe_tool_boundary` *(پیش‌فرض)* | در اولین نقطه امن بین اجرای ابزارها (بدون قطع کردن وسط یک ویرایش). |
| `after_current_turn` | بلافاصله بعد از پایان نوبت پاسخ فعلی Executor. |
| `before_phase_completion` | تجمیع می‌شود و درست قبل از بسته‌شدن فاز تحویل داده می‌شود. |
| `manual` | در صف می‌ماند تا خودتان به صورت دستی تحویل را بزنید. |

---

#### ۳. دروازه بررسی فاز (`Review Gate`)
تعیین می‌کند آیا سیستم بررسی چندعاملی می‌تواند **مانع از تکمیل شدن یک فاز** شود یا نه:

| حالت | رفتار هنگام اتمام فاز |
|---|---|
| `off` *(پیش‌فرض)* | بدون دروازه؛ اتمام فاز دقیقاً مثل حالت استاندارد LAPO انجام می‌شود. |
| `advisory` | بررسی را انجام می‌دهد و یافته‌ها را نشان می‌دهد، اما **هرگز جلوی اتمام فاز را نمی‌گیرد**. |
| `required_findings_resolved` | تا زمانی که همه ناظرهای الزامی بررسی را تمام نکنند **و** تمام یافته‌های مهم (بالاتر از حد شدت تعیین‌شده) حل یا توسط شما رد نشوند، فاز بسته نمی‌شود. |
| `required_owner_review` | تا زمانی که **Gate Owner** (به همراه ناظرهای الزامی) بررسی مستقل آخرین نسخه فایل‌ها را تمام نکند، فاز بسته نمی‌شود. |
| `manual` | تا زمانی که خودتان در پنل اصلی دکمه **Approve Phase Gate** را نزنید، فاز بسته نمی‌شود. اگر بعد از تایید حتی یک فایل تغییر کند، تایید قبلی خودکار منقضی می‌شود. |

---

#### ۴. فیلدهای مالکیت (Owner Fields)
شناسه ناظر را با پیشوند `observer:` وارد کنید (مثلاً `observer:gpt`، `observer:gemini`، `observer:deepseek`):
* **Primary Owner:** مالک اصلی در حالت‌های `single_owner` و `primary_with_fallback`.
* **Fallback Owner:** مالک پشتیبان در حالت `primary_with_fallback`.
* **Gate Owner:** ناظر الزامی در حالت `required_owner_review` (اگر خالی باشد، اولین ناظر الزامی در نظر گرفته می‌شود).

---

### ب) بخش Observers & Internal Runner (پشتیبانی از هر تعداد مدل N)

در LAPO 1.6.0 می‌توانید **هر تعداد ناظر** (۲، ۳، ۴ مدل یا بیشتر) در دو حالت تعریف کنید:

1. **فقط MCP (`Mode = MCP-Only`):** یک کلاینت خارجی (مثل ChatGPT، Claude، Gemini یا یک ایجنت MCP دیگر) با توکن خواندنی به سرور MCP متصل می‌شود و نیازی به وارد کردن API Key در LAPO نیست.
2. **اجراکننده داخلی API (`Mode = Internal Runner`):** خود LAPO پس از هر تغییر کد (با تاخیر هوشمند Debounce)، به‌صورت خودکار API مدل را صدا می‌زند و بررسی را انجام می‌دهد. کلید آن از بخش `provider_api_keys` در Vault خوانده می‌شود.

#### چک‌باکس‌ها
* **Enable automatic internal Observer Runner:** کلید اصلی روشن/خاموش کردن بررسی خودکار از طریق API. وقتی تیک آن برداشته باشد، LAPO هیچ کدی را خودکار به API خارجی ارسال نمی‌کند.
* **Require Independent-First review before Cross-Review:** تضمین می‌کند تا همه ناظرهایی که `Required = Yes` هستند بررسی مستقل خود را تمام نکنند، یافته‌هایشان برای هم نمایش داده نشود.

#### جدول ناظرها و دکمه‌ها
* **`+ Add Observer` / `Edit Selected`:** باز کردن فرم افزودن یا ویرایش ناظر:
  * **Observer ID:** نام کوتاه مثل `gpt`، `gemini`، `claude`، `deepseek` یا `qwen_local` (به صورت `observer:<id>` ذخیره می‌شود).
  * **Required for Independent-First Review Stage:** آیا این ناظر برای تکمیل مرحله اول الزامی است یا اختیاری؟
  * **Enable in Internal API Runner:** برای فراخوانی خودکار API تیک بزنید؛ برای کلاینت خارجی MCP تیک را بردارید.
  * **Provider Type:**
    * `openai` — سرویس OpenAI (حالت JSON).
    * `gemini` — سرویس Google Gemini (حالت JSON).
    * `openai_compatible` — هر سرویس سازگار با OpenAI (مثل DeepSeek، OpenRouter، vLLM، Ollama و LM Studio).
  * **Model Name:** نام دقیق مدل (مثلاً `gpt-4o`، `gemini-2.5-pro`، `deepseek-reasoner` یا `qwen2.5-coder:32b`).
  * **Vault Key ID:** نام شناسه کلید ذخیره‌شده در Vault (مثلاً `observer-openai`). **هرگز خودِ کلید API را اینجا پیست نکنید.**
  * **Base URL (اختیاری):** آدرس سرور برای مدل‌های `openai_compatible` یا محلی (مثلاً `https://api.deepseek.com/v1` یا آدرس سرور محلی Ollama/LM Studio روی پورت ۱۱۴۳۴ با پسوند `/v1`). آدرس‌های عمومی باید HTTPS باشند؛ HTTP فقط برای شبکه محلی مجاز است.
* **`Toggle Required`:** تغییر سریع وضعیت الزامی بودن (`Yes`/`No`).
* **`Remove`:** حذف ناظر انتخاب‌شده.

---

## ۳. راهنمای پنل اصلی (`Multi-Agent Review`)

| دکمه / بخش | کاربرد |
|---|---|
| **Refresh** | بارگذاری مجدد آخرین وضعیت ناظرها و پیشنهادها از دیسک. |
| **Evaluate Now** | اجرای فوری داور (`FindingArbiter`) روی یافته‌های فعلی اتاق بررسی برای ساخت یا به‌روزرسانی پیشنهادها. |
| **Run Review Now** | اجرای دستی و فوری یک دور بررسی توسط Internal Observer Runner برای فاز فعلی (بدون صبر برای Debounce). |
| **Pause Observers / Resume Observers** | توقف موقت یا ازسرگیری ارسال پیشنهادهای ناظرها بدون تغییر در فایل Policy. |
| **Settings...** | باز کردن مستقیم پنجره `LAPO Settings` روی تب **Multi-Agent Review**. |
| **جدول Proposals & Conflicts** | نمایش پیشنهادهای ادغام‌شده، اختلاف نظرها (`needs_user_decision`)، درجه اهمیت، ناظرهای دخیل و وضعیت هر مورد. |
| **Approve Selected / Reject Selected** | تایید پیشنهاد انتخاب‌شده (برای ارسال به Executor) یا رد کردن آن. |
| **Approve Phase Gate** | تایید دستی دروازه فاز در حالت `Review Gate = manual`. |

---

## ۴. ذخیره امن کلیدها در Vault

هرگز کلید API را در `review_policy.json` قرار ندهید. یک بار با دستورات زیر در PowerShell (از مسیر پروژه LAPO) کلیدها را در Vault ذخیره کنید (هنگام تایپ، کلید نمایش داده نمی‌شود):

```powershell
# کلید OpenAI
python -c "from getpass import getpass; from lapo.mcp.credentials import CredentialStore; CredentialStore().set_secret('provider_api_keys', 'observer-openai', getpass('OpenAI API Key: '), actor='local_admin')"

# کلید Gemini
python -c "from getpass import getpass; from lapo.mcp.credentials import CredentialStore; CredentialStore().set_secret('provider_api_keys', 'observer-gemini', getpass('Gemini API Key: '), actor='local_admin')"

# کلید مدل سازگار با OpenAI (مثلاً DeepSeek یا یک مقدار دلخواه مثل ollama برای سرور محلی)
python -c "from getpass import getpass; from lapo.mcp.credentials import CredentialStore; CredentialStore().set_secret('provider_api_keys', 'observer-deepseek', getpass('DeepSeek API Key: '), actor='local_admin')"
```

سپس در تنظیمات GUI، فقط نام شناسه (مثل `observer-openai`) را در فیلد **Vault Key ID** وارد کنید.

---

## ۵. مثال‌های کاربردی (۴ سناریوی آماده)

### مثال ۱: حالت امن و تعاملی با GPT + Gemini (پیشنهادی برای شروع)
**هدف:** GPT و Gemini کدها را خودکار بررسی کنند و پیشنهادها را در پنل نشان دهند، اما **فقط با تایید دستی شما** اصلاحات به Executor ارسال شود.

1. کلیدهای `observer-openai` و `observer-gemini` را در Vault ذخیره کنید (بخش ۴).
2. در **Settings... -> Multi-Agent Review**:
   * **Authority Mode:** `manual_approval`
   * **Delivery:** `safe_tool_boundary`
   * **Review Gate:** `advisory`
   * تیک **Enable automatic internal Observer Runner** را بزنید.
   * تیک **Require Independent-First review before Cross-Review** را بزنید.
3. روی `observer:gpt` کلیک کرده و **Edit Selected** را بزنید:
   * Required: `Yes` | تیک Internal Runner: `روشن`
   * Provider: `openai` | Model: `gpt-4o` | Vault Key ID: `observer-openai`
4. روی `observer:gemini` کلیک کرده و **Edit Selected** را بزنید:
   * Required: `Yes` | تیک Internal Runner: `روشن`
   * Provider: `gemini` | Model: `gemini-2.5-pro` | Vault Key ID: `observer-gemini`
5. دکمه **Apply & Save** را بزنید.
6. هنگام اجرای پروژه، پیشنهادها در جدول پنل اصلی ظاهر می‌شوند و هر مورد را خواستید با **Approve Selected** به Executor می‌فرستید.

---

### مثال ۲: استفاده صرفاً از ناظرهای خارجی MCP (بدون نیاز به API Key)
**هدف:** مدل‌هایی مثل Claude Desktop، ChatGPT یا Gemini را از طریق سرور MCP به LAPO وصل کنید تا کدها را ببینند و نظر بدهند، بدون هزینه API اضافی.

1. تیک **Enable automatic internal Observer Runner** را **خاموش** بگذارید.
2. **Authority Mode** را روی `user_only` (یا `manual_approval`) و **Review Gate** را روی `off` بگذارید.
3. ناظرها (`observer:gpt`، `observer:gemini` یا با `+ Add Observer` مثلاً `observer:claude`) را در حالت `Mode = MCP-Only` نگه دارید.
4. توکن‌های خواندنی ناظرها را در بخش `mcp_tokens` بسازید و کلاینت‌های MCP را به سرور HTTP متصل کنید.
5. پس از ثبت یافته‌ها توسط ناظرها، دکمه **Evaluate Now** را بزنید.

---

### مثال ۳: کیفیت سخت‌گیرانه با ۳ مدل (GPT + Gemini + DeepSeek یا مدل محلی Ollama/LM Studio)
**هدف:** ۳ مدل به‌صورت مستقل کد را بررسی کنند، فقط در صورت **اجماع (Consensus)** اصلاح به‌صورت خودکار ارسال شود، و تا همه خطاهای مهم رفع نشوند فاز بسته نشود.

1. کلیدهای `observer-openai`، `observer-gemini` و `observer-deepseek` (یا `observer-local` با یک مقدار دلخواه برای سرور محلی) را در Vault ذخیره کنید.
2. در **Settings... -> Multi-Agent Review**:
   * **Authority Mode:** `consensus`
   * **Delivery:** `safe_tool_boundary`
   * **Review Gate:** `required_findings_resolved`
   * هر دو چک‌باکس Runner و Independent-First را روشن کنید.
3. `observer:gpt` و `observer:gemini` را مثل مثال ۱ تنظیم کنید.
4. روی **`+ Add Observer`** بزنید:
   * Observer ID: `deepseek` (یا `qwen_local`)
   * Required: `Yes` | تیک Internal Runner: `روشن`
   * Provider: `openai_compatible`
   * Model: `deepseek-reasoner` (یا `qwen2.5-coder:32b`)
   * Vault Key ID: `observer-deepseek` (یا `observer-local`)
   * Base URL: `https://api.deepseek.com/v1` (یا آدرس `/v1` سرور محلی Ollama / LM Studio)
5. دکمه **Apply & Save** را بزنید.

---

### مثال ۴: سرپرست اصلی + پشتیبان (`primary_with_fallback`)
**هدف:** `observer:gpt` ناظر اصلی باشد و اجازه ارسال اصلاحات را داشته باشد؛ اگر GPT دچار خطا یا محدودیت شد، `observer:gemini` خودکار جایگزین شود.

1. **Authority Mode:** `primary_with_fallback`
2. **Primary Owner:** `observer:gpt`
3. **Fallback Owner:** `observer:gemini`
4. **Review Gate:** `required_owner_review` و **Gate Owner:** `observer:gpt` (اگر نمی‌خواهید قطعی API جلوی فاز را بگیرد، `advisory` بگذارید).
5. هر دو ناظر را در Internal Runner فعال کرده و **Apply & Save** را بزنید.

---

## ۶. دستورات معادل در خط فرمان (CLI)

تمام این عملیات‌ها از ترمینال هم قابل انجام است:

```powershell
# مشاهده وضعیت فعلی، ناظرها و تعداد پیشنهادها
lapo review status

# لیست پیشنهادها و اختلاف نظرها
lapo review proposals

# اجرای دستی داور (Arbiter)
lapo review evaluate

# تایید یا رد یک پیشنهاد
lapo review approve <PROPOSAL_ID>
lapo review reject <PROPOSAL_ID> --reason "False positive"

# توقف موقت یا ازسرگیری ارسال پیشنهادها
lapo review pause
lapo review resume
```
