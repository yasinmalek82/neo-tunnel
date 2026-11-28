# توسعهٔ چندسرور و چندتونل NEO Tunnel

معماری هدف یک کنترل‌کنندهٔ مستقل در ایران و چند peer خارج دارد. هر تونل می‌تواند چند مسیر انتقال داشته باشد. HAProxy مسیر اتصال TCP جدید را انتخاب می‌کند و هر mapping از نوع UDP به یک مسیر ثابت متصل می‌ماند. در صورت قطع کامل مسیرهای مدیریت، طرح بازیابی بر کنسول دو میزبان و بستهٔ عملیاتی امضاشده متکی است.

## وضعیت مراحل

| مرحله | وضعیت و معیار باقیمانده |
| --- | --- |
| M0 · خط مبنا | خط مبنا بر پایهٔ `e7fda9f` و تغییرات محلی مسیر و TUI ثبت شد. شمار فایل‌ها ۷۸ بود و بازپخش diff محتوای ۷۶ فایل قابل ردیابی در Git را بازسازی کرد. تست‌های Go، ساخت هر دو معماری و آزمایش‌های شبکه، عامل، محصول و Naive در محیط ایزوله اجرا شدند. |
| M1 · موجودی نصب قدیمی | `migration inspect` حالت خواندنی آفلاین و محلی دارد. خروجی تکرارشونده روی نمونه‌های نصب wizard، دستی، Naive مرحله‌ای و عملیات نیمه‌تمام بررسی شد. روی نصب آزمایشگاهی، ترجیح runtime و دیسک خوانده شد و شناسهٔ فرایندهای FRP، HAProxy، UDP و watch در طول بررسی ثابت ماند. |
| M2 · مالکیت و journal محلی | [مدل listener](../internal/domain/reservation.go)، [snapshot](../internal/store/snapshot.go) و [reconciler محلی](../internal/provision/local.go) پیاده و آزمایش شده‌اند. اتصال writer جدید به اجرای محصول به مرحلهٔ provisioning وابسته است. FRP و HAProxy از طریق adapter مخصوص آزمایشگاه بررسی شدند. |
| M3 · provisioning دو سر و بازیابی آفلاین | بازیابی پاسخ گم‌شدهٔ enrollment و اعتبارسنجی امضای plan آفلاین پیاده شده‌اند. RPCهای نسخه‌دار و احراز هویت peer بر اساس هویت و incarnation، اجرای عملیات از کنسول، امضای بستهٔ انتشار و receipt، و تمرین بازیابی دو میزبان باقی‌اند. |
| M4 · چند peer و چند تونل | منتظر M3. معیار پذیرش، دو peer و دست‌کم سه تونل با آزمون استقلال stop، delete و upgrade، و تحویل ماندگار اختیار نوشتن از نصب قدیمی است. |
| M5 · WSS | منتظر M4. معیار پذیرش، اعتبارسنجی گواهی، payload واقعی و reconnect با باینری بسته‌بندی‌شده در هر دو معماری است. |
| M6 · Link Lab | Quick و Extended باید از scan و calibration فعلی استفاده کنند و بودجهٔ مشترک، نتیجهٔ ناقص و بازپخش شواهد را پوشش دهند. |
| M7 · backup و جایگزینی | export رمز‌شده، restore آزمایشی و جایگزینی میزبان با هویت تازه باقی‌اند. |
| M8 · عملیات و انتشار | TUI چندتونلی، اعلان رخدادها، runbook، rollback کامل بسته و آزمون پایداری هفت‌روزه باقی‌اند. |

این شاخه یک checkpoint توسعه است. راه‌اندازی و ادارهٔ نصب موجود همچنان از CLI و writer قدیمی استفاده می‌کند. ساخت بستهٔ محلی با `deploy/package-release` یک بستهٔ آزمایشگاهی می‌سازد. نصب، ارتقا و آزمون محصول در کانتینر ایزوله انجام شده‌اند و پذیرش میدانی و انتشار نسخهٔ جدید باقی‌اند.

## بررسی یک نصب موجود

```sh
sudo neo-tunnel migration inspect --json
neo-tunnel migration inspect --iran-dir ./iran --peer-dir ./foreign --json
```

فرمان، listenerهای پیکربندی‌شده و مالک پیشنهادی آن‌ها، unitها، referenceهای گواهی و توکن، ترجیح ثبت‌شده، map روی دیسک و در حالت محلی map زندهٔ HAProxy را گزارش می‌دهد. بررسی محلی فایل تنظیم یا state را تغییر نمی‌دهد. در حالت آفلاین از پوشه‌های پاک‌سازی‌شده طبق [راهنمای README](../README.md) استفاده کنید و فایل‌های کلید خصوصی، توکن و enrollment را منتقل نکنید.

تفسیر گزارش به این صورت است.

- `pending_operation` و `retiring_candidate` تعویق تا اتمام بازیابی یا drain را نشان می‌دهند.
- `disk_route_drift` و `runtime_route_drift` از اختلاف مسیر ترجیحی خبر می‌دهند.
- `unknown_directive` محل تنظیمی را نشان می‌دهد که parser برای adoption پوشش نداده است.
- `peer_unavailable` نبود شواهد تنظیمات peer را نشان می‌دهد. `peer_live_unverified` یعنی شواهد آفلاین موجود است و هویت و مالکیت زندهٔ peer تأیید نشده‌اند. شناسه‌های بدون fingerprint معتبر موقت‌اند.

برای نمونهٔ دستی آفلاین می‌توان گزارش را بدون کلید یا سرور فعال ساخت.

```sh
fixture=$(mktemp -d)
mkdir -p "$fixture/iran" "$fixture/foreign"
cp examples/controller.json examples/agent.json examples/frps-*.toml \
  examples/haproxy.cfg examples/route.map "$fixture/iran/"
cp examples/agent.json examples/frpc-*.toml "$fixture/foreign/"
go run ./cmd/neo-tunnel migration inspect \
  --iran-dir "$fixture/iran" --peer-dir "$fixture/foreign" --json
```

## بازتولید اعتبارسنجی

برای build به Go 1.26 نیاز است. آزمایش‌های شبکه و محصول به Docker با کانتینر Linux، cgroup v2 و مجوزهای لازم در همان محیط آزمایشگاهی نیاز دارند. بسته‌های منتشرشده یا سرورهای واقعی در این آزمون‌ها تغییر نمی‌کنند.

```sh
go test -race -count=1 ./...
go vet ./...
make linux
bash -n install.sh deploy/frp-run deploy/package-release
git diff --check
```

بسته را از همین checkout بسازید و نصب تمیز و در صورت وجود بستهٔ پیشین، ارتقا را بیازمایید. گزینهٔ `--upgrade-from` مسیر یک بستهٔ محلی `v0.2.1` را می‌پذیرد. [آزمون محصول](../tests/product_lab.py)

```sh
bash deploy/package-release
docker build -t neo-tunnel-systemd:debian13 -f tests/Systemd.Dockerfile tests
python3 tests/product_lab.py --bundle build/release
# Optional with a local v0.2.1 bundle
python3 tests/product_lab.py --bundle build/release --upgrade-from "$PREVIOUS_BUNDLE"
```

آزمون شبکه، کنترلر، عامل و مسیر آزمایشی Naive از [lab‌های مخزن](../tests) استفاده می‌کنند. سناریوی شبکه TCP و UDP، افت کیفیت مسیر، حفظ نشست TCP روی مسیر سالم، رد شواهد منقضی و خرابی یک‌طرفه را پوشش می‌دهد. فرمان‌ها و نسخهٔ باینری‌ها در بخش «آزمایش‌های بازتولیدپذیر» README آمده‌اند.

آزمون‌های موفقیت و شکست journal در `internal/store` و `internal/provision` با Go اجرا می‌شوند. برای تزریق خطای filesystem، در یک Linux آزمایشگاهی `strace` و یک mount موقت اختصاصی ۶۴ KiB در اختیار تست بگذارید. تست Linux فرایند را قبل و بعد از `rename` قطع می‌کند، خطای `fsync` دایرکتوری را تزریق می‌کند و محتوای snapshot پس از هر خطا را بررسی می‌کند. [آزمون دوام](../internal/durable/file_test.go)

```sh
NEO_TEST_FULL_FS=/path/to/isolated-64k-tmpfs go test -v -count=1 ./internal/durable
NEO_TEST_FRPS=/path/to/frps NEO_TEST_HAPROXY=/path/to/haproxy \
  go test -v -count=1 ./internal/provision -run TestLocalFRPHAProxyOwnershipAndExternalBindRace
```

برای بازتولید reboot، باینری تست `internal/store` را در کانتینر systemd مطابق معماری بسازید یا mount کنید. `TestSnapshotAcrossSystemRestart` را با `NEO_TEST_RESTART_PHASE=prepare` اجرا کنید، کانتینر را restart کنید و تست را با `NEO_TEST_RESTART_PHASE=check` تکرار کنید. هر دو اجرا باید `NEO_TEST_RESTART_STATE` یکسان روی filesystem ماندگار کانتینر داشته باشند. [آزمون restart](../internal/store/snapshot_test.go)

## قراردادهای قابل بررسی

- snapshot یک میزبان مالکیت و intent را با هم ثبت می‌کند. revision قدیمی یا digest متفاوت باعث رد plan می‌شود. تکرار درخواست با محتوای یکسان همان receipt را برمی‌گرداند.
- رزرو در وضعیت نتیجهٔ نامعلوم حفظ می‌شود. تأیید اثر به مشاهدهٔ نسل، fence و digest متکی است. آزادسازی بعد از اثبات نبود اثر و جلوگیری از اجرای دیرهنگام همان عملیات انجام می‌شود.
- enrollment تازه، کلید و CSR را قبل از درخواست ثبت می‌کند. پاسخ دوباره فقط با grant معتبر، همان شناسهٔ درخواست و همان CSRها صادر می‌شود. درخواست legacy بدون شناسه همان رفتار یک‌بارمصرف را دارد. [آزمون enrollment](../cmd/neo-tunnel/product_test.go)
- اعتبارسنجی plan آفلاین، امضای Ed25519، شناسهٔ میزبان و incarnation، انقضا و revision را بررسی می‌کند. انتشار کلید اعتماد و اتصال این مسیر به کنسول جزو کار باقیماندهٔ M3 است. [اعتبارسنجی امضا](../internal/provision/offline.go)
