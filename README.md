# OpenRed — ابزار اتوماسیون Open Redirect

ابزار خط فرمانی برای خودکارسازی کامل متودولوژی تست **Open Redirect** با **دو متد**، ورودی تعاملی (تارگت تکی یا لیست تارگت‌ها) و موتور **۵۲۰ پایلود دسته‌بندی‌شده و سطح‌بندی‌شده (L1/L2/L3)**.

> ⚠️ **فقط روی تارگت‌هایی که مجاز به تست هستید استفاده کنید** (scope باگ‌بانتی / تست نفوذ مجاز).

---

## ۱) پیش نیاز ها 

فقط **Python 3** (کتابخانه‌ی خارجی لازم نیست). ابزارهای زیر *اختیاری* هستند؛ اگر نصب باشند ابزار از خودشان استفاده می‌کند، وگرنه **fallback داخلی** اجرا می‌شود:

| ابزار | نقش در متودولوژی | fallback داخلی |
|---|---|---|
| `gau` | کراول/آرشیو | Wayback CDX API (پایتون خالص) |
| `waybackurls` | کراول/آرشیو | Wayback CDX API |
| `katana` | کراول زنده | spider داخلی (index + robots + sitemap + BFS لینک‌ها) |
| `ffuf` | endpoint و param fuzzing | بررسی داخلی مسیرها + param-fuzz داخلی |
| `paramspider` | استخراج پارامتر از آرشیو | رد شدن مرحله |
| `gf` + الگوهای redirect | فیلتر کاندیداها | regex داخلی (الگوی Gf-Patterns، ~۹۰ پارامتر) |
| `uro` | حذف URLهای مشابه | uro-lite داخلی |
| `qsreplace` | جایگزینی مقادیر پارامتر | سازنده‌ی URL داخلی |
| `httpx-toolkit` | تأیید انبوه | موتور تأیید داخلی (تحلیل Location + زنجیره‌ی ریدایرکت) |
| `oralyzer.py` | متد ۲ | تستر سریع داخلی (۱۶ پایلود کلیدی) |

نصب اختیاری‌ها:

```bash
pip install uro qsreplace            # پایتونی
go install github.com/lc/gau/v2/cmd/gau@latest
go install github.com/tomnomnom/waybackurls@latest
go install github.com/tomnomnom/gf@latest && git clone https://github.com/1ndianl33t/Gf-Patterns ~/.gf/patterns
go install github.com/projectdiscovery/katana/cmd/katana@latest
go install github.com/ffuf/ffuf/v2@latest
```

## ۲) اجرا

### حالت تعاملی (پیش‌فرض)

```bash
python3 openred.py
```

برنامه اول ازت **ورودی تارگت** را می‌پرسد:

```
[1] یک تارگت (URL یا دامنه)
[2] لیست تارگت‌ها (فایل — مثلا خروجی subfinder)
```

بعد **متد** و اختیاراً **دامنه‌ی whitelisted** برای تست‌های bypass را می‌پرسد.

### حالت فلگ‌ها (غیرتعاملی)

```bash
python3 openred.py --target example.com --method 1
python3 openred.py --list subdomains.txt --method 2 --whitelisted trusted.com
```

| فلگ | پیش‌فرض | توضیح |
|---|---|---|
| `--target` | — | یک تارگت (دامنه یا URL) |
| `--list` | — | فایل لیست تارگت‌ها (هر خط یک دامنه) |
| `--method` | تعاملی | `1` پایپ‌لاین کامل / `2` سریع (Oralyzer-style) |
| `--evil` | `evil.com` | دامنه‌ی مارکر/attacker (توکن `evil.com`) |
| `--whitelisted` | دامنه‌ی تارگت | توکن `whitelisted.com` (پایلودهای bypass وایت‌لیست) |
| `--google` | `google.com` | توکن `google.com` |
| `--ld` | خام بماند | جایگزینی توکن یونیکد `localdomain.pw` |
| `--payloads` | `payloads/payloads.txt` | فایل پایلود |
| `--max-payloads` | ۰ (همه) | محدود کردن تعداد پایلود |
| `--threads` | ۲۰ | تعداد رشته‌های موتور پیلود |
| `--timeout` | ۸ | تایم‌اوت هر درخواست |
| `--oralyzer` | — | مسیر oralyzer.py برای متد ۲ |
| `--output` | `openred_output` | پوشه‌ی خروجی |

## ۳) متد ۱ — پایپ‌لاین کامل متودولوژی

دقیقاً همان ترتیب متودولوژی، مرحله‌به‌مرحله با نمایش زنده در ترمینال:

```
STEP 1  کراول: gau + waybackurls + katana        (فایل جدا برای هر منبع)
STEP 2  ffuf endpoint discovery                  (?FUZZ روی مسیرها)
STEP 3  ffuf param fuzzing + paramspider         (?FUZZ=https://evil.com -mc 3xx)
STEP 4  ادغام همه منابع + حذف تکراری             -> all_urls.txt
STEP 5  gf redirect -> uro                       -> redirect_candidates.txt / unique_candidates.txt
STEP 6  موتور پیلود: هر کاندیدا × ۵۲۰ پایلود + تأیید (تحلیل Location، زنجیره‌ی ریدایرکت، تشخیص reflection)
STEP 7  گزارش: redirect_results.txt / vulnerable.txt / summary.json / report.html
```

`redirect_results.txt` بر اساس **کد وضعیت** مرتب می‌شود — همان‌طور که در متودولوژی گفته شد، دنبال **301/302** و **200** بگرد:

```bash
grep -P "^(301|302|307|200)\t" redirect_results.txt
```

## ۴) متد ۲ — سریع (Oralyzer-style ولی با همه کراولرها)

به جای فقط `waybackurls`، از **هر سه کراولر** استفاده می‌شود:

```
gau + waybackurls + katana  ->  gf redirect  ->  qsreplace -a  ->  oralyzer.py (یا تستر داخلی)
```

اگر `--oralyzer /path/oralyzer.py` بدهی، خروجی واقعی Oralyzer برای هر URL استریم می‌شود؛ وگرنه تستر داخلی سریع با ۱۶ پایلود کلیدی اجرا می‌شود.

## ۵) پایلودها و سطح‌بندی

`payloads/payloads.txt` شامل **۵۲۰ پایلود** در ۱۶ دسته‌ی مرتب‌شده است (ابتدای فایل، توکن‌ها توضیح داده شده‌اند):

| دسته | سطح |
|---|---|
| BASIC, SLASH, AT_USERINFO, WHITELIST, ENCODING, NULLBYTE_CTRL, TAB_LF, BACKSLASH, IP_FORMAT, DOT_SEGMENT, UNICODE_HOMOGLYPH, PORT_FRAGMENT | **L1** — Open Redirect |
| CRLF_COMBO, CACHE_COMBO | **L2** — OR + CRLF/Header Injection یا Cache Poisoning |
| XSS_COMBO (`javascript:`/`data:`), SSRF_COMBO (169.254.169.254 و metadata...) | **L3** — ترکیب حیاتی |

توکن‌ها موقع اجرا جایگزین می‌شوند:

- `whitelisted.com` → **دامنه‌ی تارگت** (یا `--whitelisted`) — پس پایلودهای bypass وایت‌لیست خودکار به تارگت صحه می‌گذارند
- `evil.com` → `--evil` (دامنه‌ی مارکر خودت؛ برای تست‌های blind دامنه‌ی interactsh/collaborator بده)
- `Ⓛ𝐨𝗰�𝕝ⅆ𝓸ⓜₐℹⓃ｡Ｐⓦ` → به‌صورت پیش‌فرض **خام می‌ماند** (خود تکنیک homoglyph است)؛ با `--ld` جایگزین کن

هر یافته در خروجی با **سطح (L1/L2/L3)** و **دسته** برچسب می‌خورد؛ یافته‌های XSS دو نوع‌اند:
- `[L3] redirect به javascript:/data:` — سرور ریدایرکت می‌دهد؛ **تأیید نهایی با مرورگر**
- `[L3*] reflection` — پایلود در پاسخ 200 منعکس شده؛ **نیاز به تأیید مرورگر**

## ۶) فایل‌های خروجی

`<output>/<target>/method<N>/` :

- `01_urls_gau.txt` … `06_paramspider.txt` — خروجی هر منبع (برای دیباگ)
- `all_urls.txt` — ادغام + dedupe
- `redirect_candidates.txt` / `unique_candidates.txt` — خروجی gf/uro
- `redirect_results.txt` — **تمام تست‌ها با کد وضعیت** (`code\tkind\tlevel\turl\tlocation`)
- `vulnerable.txt` — یافته‌های تأییدشده گروه‌بندی‌شده بر اساس سطح
- `summary.json` — خلاصه‌ی ماشین‌خوان
- `report.html` — گزارش RTL فارسی برای مرورگر

## ۷) نکته‌ها

- پایلودهای «تفاوت پارسر» (بک‌اسلش، یونیکد، `////` و...) از طرف سربر تحلیل می‌شوند؛ بعضی فقط در مرورگر به ریدایرکت واقعی می‌رسند — موارد مرزی را دستی چک کن.
- برای تست‌های blind، `--evil` را روی دامنه‌ی OOB خودت (interactsh و غیره) بگذار.
- با `--max-payloads 40` می‌توانی یک پاس سریع بگیری و بعد ران کامل بزنی.

## ۸) تست محلی با اپ دمو

پوشه‌ی `demo/` یک اپ آسیب‌پذیر تعمدی (فقط لکل) دارد تا ابزار را بدون تارگت واقعی تست کنی:

```bash
python3 demo/mock_target.py &        # اپ دمو روی 127.0.0.1:8899 بالا می‌آید
python3 openred.py --target http://127.0.0.1:8899 --method 1
```

نمونه‌ی خروجی واقعی این دمو: [demo/report_sample.html](demo/report_sample.html) (۲۵۹۵ تست، ۵۰۷ یافته).

## ۹) ساختار مخزن

```
openred/
├── openred.py                      # ابزار اصلی (متد ۱ و ۲)
├── payloads/payloads.txt           # ۵۲۰ پایلود، ۱۶ دسته، L1/L2/L3
├── wordlists/redirect_params.txt   # پارامترهای ریدایرکت
├── wordlists/redirect_paths.txt    # مسیرهای ریدایرکت
├── demo/mock_target.py             # اپ آسیب‌پذیر دمو (لکل)
├── demo/report_sample.html         # نمونه گزارش خروجی
├── LICENSE (MIT)
└── README.md
```

## ۱۰) لایسنس

MIT — استفاده، تغییر و انتشار آزاد است. مسئولیت استفاده‌ی نادرست با کاربر است؛ این ابزار فقط برای تست‌های مجاز ساخته شده.

