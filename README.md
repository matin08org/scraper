# Linka API Discovery

ابزار تحلیل منابع عمومی و درخواست‌های شبکه‌ی نقشه‌ی Linka. این ابزار فقط صفحات و منابع عمومی قابل دسترس بدون ورود را بررسی می‌کند؛ هیچ احراز هویت، دور زدن دسترسی یا حدس‌زدن مسیرهای خصوصی انجام نمی‌دهد.

## اجرای سریع در ویندوز

1. مخزن را از GitHub با Code → Download ZIP دریافت و Extract کن.
2. وارد پوشه‌ی scraper شو.
3. روی run.bat دوبار کلیک کن.
4. در پایان، گزارش در پوشه‌ی output ساخته می‌شود؛ فایل report.html را با مرورگر باز کن.

بار اول ممکن است نصب Python dependencies و Chromium کمی زمان ببرد.

## اجرای دستی

نیازمند Python 3.10 یا جدیدتر:

```bat
py -m pip install -r requirements.txt
py -m playwright install chromium
py linka_discovery.py
```

اگر نصب Chromium ممکن نبود، حالت بدون مرورگر:

```bat
py linka_discovery.py --no-browser
```

## تنظیم آدرس و محدودیت‌ها

آدرس پیش‌فرض:
https://linka.ir/map?coordinates

نمونه:

```bat
py linka_discovery.py --url "https://linka.ir/map?coordinates" --max-pages 8 --timeout 20
```

گزینه‌ها:
- --url: صفحه‌ی شروع
- --max-pages: حداکثر تعداد صفحات HTML هم‌دامنه (پیش‌فرض 8)
- --timeout: زمان انتظار هر درخواست برحسب ثانیه (پیش‌فرض 20)
- --no-browser: فقط بررسی HTML و فایل‌های JS، بدون Playwright
- --output: مسیر پوشه‌ی خروجی (پیش‌فرض output)

## خروجی‌ها

- output/report.html: گزارش خوانا و قابل جست‌وجو در مرورگر
- output/report.json: داده‌ی کامل ساختاریافته
- output/discovered_scripts/: فایل‌های JavaScript عمومی دریافت‌شده
- output/run.log: لاگ اجرای ابزار

## دامنه و حریم خصوصی

ابزار فقط روی hostname آدرس شروع کار می‌کند و درخواست‌های GET عمومی می‌فرستد. درخواست‌های مشاهده‌شده در مرورگر ثبت می‌شوند، اما بدنه‌ی درخواست‌ها، کوکی‌ها، هدرهای Authorization و مقادیر حساس ذخیره نمی‌شوند. خروجی را پیش از انتشار عمومی بررسی کن؛ URLها ممکن است شامل شناسه‌ها یا مختصات باشند.

این ابزار برای تحلیل فنی منابع عمومی است و تضمینی درباره‌ی وجود یا قابل استفاده بودن APIهای کشف‌شده نمی‌دهد.
