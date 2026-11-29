# توسعهٔ چندسرور و چندتونل NEO Tunnel

معماری هدف یک کنترل‌کنندهٔ مستقل در ایران و چند peer خارج دارد. هر تونل می‌تواند چند مسیر انتقال داشته باشد. HAProxy مسیر اتصال TCP جدید را انتخاب می‌کند و هر mapping از نوع UDP به یک مسیر ثابت متصل می‌ماند. در صورت قطع کامل مسیرهای مدیریت، طرح بازیابی بر کنسول دو میزبان و بستهٔ عملیاتی امضاشده متکی است.

## وضعیت مراحل

| مرحله | وضعیت و معیار باقیمانده |
| --- | --- |
| M0 · خط مبنا | خط مبنا بر پایهٔ `e7fda9f` و تغییرات محلی مسیر و TUI ثبت شد. شمار فایل‌ها ۷۸ بود و بازپخش diff محتوای ۷۶ فایل قابل ردیابی در Git را بازسازی کرد. تست‌های Go، ساخت هر دو معماری و آزمایش‌های شبکه، عامل، محصول و Naive در محیط ایزوله اجرا شدند. |
| M1 · موجودی نصب قدیمی | `migration inspect` حالت خواندنی آفلاین و محلی دارد. خروجی تکرارشونده روی نمونه‌های نصب wizard، دستی، Naive مرحله‌ای و عملیات نیمه‌تمام بررسی شد. روی نصب آزمایشگاهی، ترجیح runtime و دیسک خوانده شد و شناسهٔ فرایندهای FRP، HAProxy، UDP و watch در طول بررسی ثابت ماند. |
| M2 · مالکیت و journal محلی | [مدل listener](../internal/domain/reservation.go)، [snapshot](../internal/store/snapshot.go) و [reconciler محلی](../internal/provision/local.go) پیاده و آزمایش شده‌اند. آزمون adapter قدیمی آزمایشگاه برای FRP و HAProxy باقی است. فرمان اختیاری M3a از همین journal استفاده می‌کند. |
| M3a · اجرای محلی قابل‌بازیابی | ایجاد نسل اول TCP در سمت ایران با `neo-tunnel local` و peer از پیش پیکربندی‌شده پیاده شد. آزمایش انتها‌به‌انتها در Linux/systemd arm64 اجرا شد. ساخت Linux amd64 موفق بود و آزمون کامل runtime آن در این محیط مسدود شد. |
| M3b · رزرو احرازشدهٔ راه دور | قرارداد opt-in نسخهٔ ۲ برای capability، رزرو و بازیابی receipt پیاده شد. بازیابی ACK پس از راه‌اندازی فرایندهای تازه روی دو میزبان آزمایشگاهی Linux/systemd arm64 تأیید شد. |
| M3c · فعال‌سازی آنلاین دو سر | فرمان یکپارچهٔ ایجاد نسل اول TCP، تأیید دادهٔ رفت‌وبرگشت، ادامه از journal و لغو قبل از Ready در آزمایشگاه دو میزبان Linux/systemd arm64 تأیید شدند. اجرای amd64 باقی است. |
| ادامهٔ M3 · بازیابی کنسولی | بازیابی پاسخ گم‌شدهٔ enrollment و اعتبارسنجی امضای plan آفلاین پیاده شده‌اند. اتصال بستهٔ امضاشده و receipt به اجرای کنسولی و تمرین بازیابی دو میزبان باقی‌اند. |
| M4 · چند peer و چند تونل | منتظر M3. معیار پذیرش، دو peer و دست‌کم سه تونل با آزمون استقلال stop، delete و upgrade، و تحویل ماندگار اختیار نوشتن از نصب قدیمی است. |
| M5 · WSS | منتظر M4. معیار پذیرش، اعتبارسنجی گواهی، payload واقعی و reconnect با باینری بسته‌بندی‌شده در هر دو معماری است. |
| M6 · Link Lab | Quick و Extended باید از scan و calibration فعلی استفاده کنند و بودجهٔ مشترک، نتیجهٔ ناقص و بازپخش شواهد را پوشش دهند. |
| M7 · backup و جایگزینی | export رمز‌شده، restore آزمایشی و جایگزینی میزبان با هویت تازه باقی‌اند. |
| M8 · عملیات و انتشار | TUI چندتونلی، اعلان رخدادها، runbook، rollback کامل بسته و آزمون پایداری هفت‌روزه باقی‌اند. |

این شاخه یک checkpoint توسعه است. راه‌اندازی و ادارهٔ نصب موجود همچنان از CLI و writer قدیمی استفاده می‌کند. ساخت بستهٔ محلی با `deploy/package-release` یک بستهٔ آزمایشگاهی می‌سازد. نصب، ارتقا و آزمون محصول در کانتینر ایزوله انجام شده‌اند و پذیرش میدانی و انتشار نسخهٔ جدید باقی‌اند.

گزارش مراحل M3 بر اساس کد و آزمون‌های worktree توسعه است. خط مبنای محلی M3a و M3b در `4ee88fc` ثبت شد. بازتولید آزمون‌ها به checkout دارای پیاده‌سازی و اسکریپت‌های همان مرحله نیاز دارد.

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

## اجرای محلی M3a

روی میزبان آزمایشگاهی Linux با systemd، cgroup v2، شناسهٔ ماندگار ماشین و دسترسی root، با ایجاد فایل مالکیت محلی زیر مسیر `local` فعال می‌شود. باینری‌ها باید فایل اجرایی متعلق به root باشند و مسیرهایشان از symlink یا پوشهٔ قابل‌نوشتن برای دیگران عبور نکند. SHA-256 را از باینری‌های تأییدشدهٔ همان معماری بگیرید. در آزمایشگاه از FRP 0.72.0 و HAProxy 3.4.7 استفاده شد.

نمونهٔ `/etc/neo-tunnel-local/inventory.json` با مسیرهای نمونه و جای‌خالی برای digestها

```json
{
  "version": 1,
  "server_id": "iran-lab",
  "frps": {"path": "/usr/local/libexec/neo-tunnel/frps", "sha256": "<sha256>"},
  "haproxy": {"path": "/usr/local/libexec/neo-tunnel/haproxy", "sha256": "<sha256>"},
  "protected_listeners": [{
    "purpose": "legacy-ingress",
    "listener": {"namespace": "host", "address": "0.0.0.0", "protocol": "tcp", "port": 16443}
  }]
}
```

`protected_listeners` اختیاری است. listenerهای رزروشدهٔ نصب قدیمی را در آن وارد کنید، از جمله listenerهایی که فعلاً فعال نیستند. kernel برای تشخیص listenerهای زنده، از جمله bind خارجی هم‌پوشان، جداگانه بررسی می‌شود. journal و artifactها در `/var/lib/neo-tunnel-local` ذخیره می‌شوند. unitهای اختصاصی با پیشوند `neo-m3a-` در systemd ثبت می‌شوند و پس از راه‌اندازی مجدد میزبان خودکار بالا می‌آیند. سرویس‌ها با کاربر پویا اجرا می‌شوند و هر کدام فقط فایل تنظیم خودش را با mount خواندنی دریافت می‌کند. مسیرهای داده، unitها و route map نصب legacy در جریان عملیات این فرمان ویرایش نمی‌شوند. [راهنمای systemd](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html)

نمونهٔ manifest نسل اول را با توکن مخصوص همان peer در یک فایل خصوصی ذخیره کنید. `control` باید IPv4 مشخص و قابل‌دسترسی از peer باشد. `ingress` و پورت backend در این نمونه محلی‌اند. هر سه پورت TCP باید دست‌کم ۱۰۲۴ باشند. peer باید با TLS و همین توکن به `control` متصل شود و یک TCP proxy با `remotePort` برابر `proxy_port` به برنامهٔ خود بدهد. در این برش هویت peer از طریق RPC یا گواهی اختصاصی provisioning بررسی نشده است. [مرجع تنظیمات FRP](https://gofrp.org/en/docs/reference/server-configures/)

```json
{
  "version": 1,
  "request_id": "lab-create-1",
  "owner_id": "lab-a",
  "generation": 1,
  "control": "192.0.2.10:20000",
  "ingress": "127.0.0.1:20001",
  "proxy_port": 20002,
  "token": "replace-with-fixture-token"
}
```

```sh
sudo neo-tunnel local plan --manifest instance.json > plan.json
sudo neo-tunnel local apply --manifest instance.json --plan plan.json
sudo neo-tunnel local inspect --request lab-create-1
sudo neo-tunnel local resume --request lab-create-1
```

- `plan` تنظیمات تولیدشده را با باینری‌های pinned بررسی می‌کند و پیش‌نمایش JSON بدون توکن می‌دهد. `apply` تطابق با پیش‌نمایش را بررسی می‌کند و پس از اعتبارسنجی، artifact و رزرو را پیش از اولین start ثبت می‌کند. تکرار درخواست با همان plan از همان receipt استفاده می‌کند. تغییر محتوای همان درخواست یا generation بزرگ‌تر از یک رد می‌شود.
- `stage` مرحلهٔ ثبت‌شدهٔ journal است. `observation` شواهد زنده را بیان می‌کند. `Present` یعنی هر دو unit و invocation و باینری‌هایشان تأیید شده‌اند، محتوای config روی دیسک و در mount فرایند مطابق artifact است و مالک هر سه socket با cgroup و FD همان فرایند تطبیق دارد. رسیدن payload به برنامهٔ peer را جداگانه با آزمون انتها‌به‌انتها بررسی کنید.
- `FencedAbsent` به mask ماندگار هر دو unit، نبود لینک راه‌اندازی خودکار، job، فرایند و listener منطبق نیاز دارد. یک unit نیمه‌فعال، job معلق، تغییر artifact یا سوکتی با مالک نامعلوم نتیجهٔ `Unverified` دارد. `resume` ابتدا inspect می‌کند و فقط در صورت امکان همان فعال‌سازی را ادامه می‌دهد. اگر اثر تأیید نشود، رزروها حفظ می‌شوند.
- `Applying` همراه با `Present` تا ثبت durable نتیجهٔ `OutcomeUnknown` دارد. `Applied` و `Reverted` از ترکیب stage و شواهد گزارش می‌شوند. اگر شواهد نصب قبلاً Applied دیگر قابل تأیید نباشند، stage تاریخی حفظ می‌شود و نتیجهٔ مشاهدهٔ فعلی `OutcomeUnknown` است. `apply` و `resume` در وضعیت نامعلوم با کد خروج غیرصفر پایان می‌یابند.

### بازتولید آزمایش M3a

`tests/m3a_lab.py` دو کانتینر systemd روی شبکهٔ داخلی Docker ایجاد می‌کند. فرایند مدیر با `SIGKILL` از بیرون قطع می‌شود و فرایند بعدی فقط از state ماندگار و runtime برای بازیابی استفاده می‌کند. برای اجرای مثال، `FRP_DIR` و `HAPROXY_BIN` را روی باینری‌های محلی تأییدشدهٔ معماری انتخابی بگذارید. اسکریپت ساخت بسته در بخش بعد منبع تهیهٔ این باینری‌هاست.

```sh
make linux
arch=arm64  # or amd64 on a Docker host that can execute linux/amd64
fixture="$PWD/build/lab/$arch"
mkdir -p "$fixture"
install -m 755 "build/linux-$arch/neo-tunnel" "$FRP_DIR/frps" "$FRP_DIR/frpc" "$fixture/"
install -m 755 "$HAPROXY_BIN" "$fixture/haproxy"
docker build --platform "linux/$arch" -t "neo-m3a-systemd:$arch" -f tests/Systemd.Dockerfile tests
python3 tests/m3a_lab.py --image "neo-m3a-systemd:$arch" --fixture "$fixture" --platform "linux/$arch"
```

در اجرای arm64، هر سه قطع اصلی و یک start job واقعاً معلق به `Applied/Present` رسیدند و payload به برنامهٔ peer رسید. شمار زیر تعداد unitهای فعال نمونهٔ هدف است. هر نمونهٔ کامل یک frps و یک HAProxy دارد. شمار نمونه‌ها و PIDهای مالک در خروجی JSON آزمون نیز ثبت می‌شود.

| نقطهٔ قطع | وضعیت پیش از resume | unitهای فعال هدف | مالک listenerها پس از resume |
| --- | --- | --- | --- |
| پس از ثبت intent | `Applying / Unverified` | ۰ به ۲ | carrier و proxy با frps، ingress با HAProxy |
| فقط frps شروع شده | `Applying / Unverified` | ۱ به ۲ | frps حفظ شد و HAProxy همان نمونه بالا آمد |
| هر دو engine شروع شده‌اند، قبل از ثبت نتیجه | `Applying / Present` | ۲ به ۲ | هر دو PID و socketهایشان حفظ شدند |
| start job زندهٔ systemd | `Applying / Unverified` | ۰ ← ۲ پس از رفع انتظار | تا اتمام job هر سه رزرو حفظ شدند |

تکرار درخواست همسان، رد محتوای متفاوت، دو apply و دو resume هم‌زمان، رد نسل دوم بدون تغییر snapshot، bind خارجی، تغییر artifact و اثبات `FencedAbsent` با mask ماندگار پوشش داده شدند. HAProxy با نام legacy و route map آن حفظ شدند و همان نشست TCP غیرهدف پیش و پس از عملیات پاسخ گرفت. پس از restart محیط systemd، فرایند تازه stage و شواهد را دوباره تشخیص داد و payload با invocationهای تازه عبور کرد. این restart در کانتینر با filesystem ماندگار اجرا شد.

| آزمون | Linux arm64 | Linux amd64 |
| --- | --- | --- |
| Cross-build | موفق | موفق |
| اجرای انتها‌به‌انتها با systemd | موفق | اجرا نشد. Docker این میزبان در اجرای amd64 خطای `exec format error` داد. |

دامنهٔ M3a ایجاد اولیهٔ TCP در یک سمت است. کاربرد این مسیر برای cutover یا جایگزینی generation Applied به ادامهٔ M3 موکول شده است.

## رزرو احرازشدهٔ راه دور M3b

کنترل‌کنندهٔ ایران با `neo-tunnel remote` به یک agent از پیش معرفی‌شده وصل می‌شود. transport همان listener مدیریتی mTLS عامل است. فعال‌سازی API جدید به تعریف `remote_provisioning` در تنظیم محلی agent نیاز دارد. APIهای `/v1` و فرمان `neo-tunnel local` مسیرهای موجود خود را دارند.

| RPC | درخواست | نتیجهٔ موفق |
| --- | --- | --- |
| `GET /v2/provision/capabilities` | بدون body | نسخهٔ ۲، هویت peer و کنترل‌کننده، عملیات مجاز و revision کنونی Store |
| `POST /v2/provision/prepare` | `target`، `plan` و `plan_digest` | هویت دو طرف، عملیات با stage برابر `Reserved` و receipt شامل request ID، digest، revision و fence، همراه با claimهای ثبت‌شده |
| `POST /v2/provision/inspect` | `target`، `request_id` و `plan_digest` | همان شواهد رزرو پس از تأیید دوام Store |

`target` زوج `server_id` و `incarnation` است. `request_not_found` فقط نبود رکورد در زمان مشاهده را گزارش می‌کند. `resume` اگر همین پاسخ را از peer احرازشده بگیرد، دقیقاً همان intent ثبت‌شده را دوباره به `Prepare` می‌فرستد. خطاهای `wrong_target`، `plan_digest_mismatch`، `request_mismatch`، `stale_revision`، `owner_busy`، `stale_generation` و `port_conflict` بدون رزرو تازه برمی‌گردند. درخواست همسان receipt قبلی را نگه می‌دارد. `Prepare` برای اجرای engine یا تغییر route فراخوانی ندارد.

### اعتماد و journal

گواهی‌ها، CA و کلیدهای هر نقش را در کنسول دو میزبان معرفی کنید. fingerprint از SHA-256 کل گواهی leaf به فرمت DER به دست می‌آید. Agent زنجیرهٔ گواهی client را با CA مدیریتی تأیید می‌کند و fingerprint leaf تأییدشده را به زوج هویت کنترل‌کننده و فهرست `allow` مقید می‌کند. Controller زنجیره، نام مقصد در SAN و fingerprint leaf سرور را بررسی می‌کند و هویت‌های پاسخ را با تنظیم خودش تطبیق می‌دهد. `server_id` ارسالی تنها برای تطبیق scope درخواست استفاده می‌شود. redirect، proxy محیط و fallback مسیرهای قدیمی در این کلاینت به کار نمی‌روند.

این فیلد را به تنظیم موجود agent اضافه کنید و فایل‌های اعتماد را با مجوزهای سرویس خودش نصب کنید.

```json
{
  "remote_provisioning": {
    "node": {"server_id": "peer-lab", "incarnation": "peer-02"},
    "controller": {
      "node": {"server_id": "iran-lab", "incarnation": "iran-01"},
      "certificate_sha256": "<controller leaf DER SHA-256>"
    },
    "allow": ["capabilities", "prepare", "inspect"]
  }
}
```

نمونهٔ تنظیم جداگانهٔ CLI کنترل‌کننده

```json
{
  "node": {"server_id": "iran-lab", "incarnation": "iran-01"},
  "peer": {
    "node": {"server_id": "peer-lab", "incarnation": "peer-02"},
    "certificate_sha256": "<peer leaf DER SHA-256>"
  },
  "endpoint": "https://peer-lab.example:18444",
  "state_dir": "/var/lib/neo-tunnel-remote-controller",
  "identity": {
    "cert": "/etc/neo-tunnel/secrets/controller.crt",
    "key": "/etc/neo-tunnel/secrets/controller.key",
    "ca": "/etc/neo-tunnel/secrets/management-ca.crt"
  }
}
```

fingerprint را در کنسول محلی از گواهی طرف مقابل بگیرید. در plan مقصد peer، `expected_revision` را از Capabilities و `request_id` را از عملیات خودتان تعیین کنید. plan شامل `server_id`، `owner_id`، `generation`، `artifact_digest` و `claims` نیز هست. `remote digest` digest پایدار این plan را پیش از ارسال محاسبه می‌کند.

```sh
openssl x509 -in peer.crt -outform DER | openssl dgst -sha256
neo-tunnel remote capabilities --config controller.json
digest=$(neo-tunnel remote digest --plan peer-plan.json)
neo-tunnel remote prepare --config controller.json --plan peer-plan.json --digest "$digest"
neo-tunnel remote status --config controller.json --request example-request
neo-tunnel remote resume --config controller.json --request example-request
```

روی controller، request کامل، هویت و pin دو سر و وضعیت `Unknown` پیش از اولین RPC به‌صورت durable ثبت می‌شوند. `status` بدون RPC journal محلی را می‌خواند. timeout یا پاسخ نامعتبر intent را در `Unknown` نگه می‌دارد. `Prepared` فقط بعد از تطبیق هویت، stage، نسل، claimها و receipt و ثبت durable آن گزارش می‌شود. قفل journal فقط در عملیات محلی فایل نگه داشته می‌شود. روی peer، Store زیر `$AGENT_STATE_DIR/remote-provision` و فایل binding دو نصب نگهداری می‌شوند. استفاده از همان state با incarnation متفاوت رد می‌شود. در M3b، Store صرفاً journal رزروهای کنترل‌کننده است و موجودی listenerهای legacy و runtime را جمع نمی‌کند.

### شواهد و فرمان آزمایش

اسکریپت روی دو کانتینر systemd در شبکهٔ داخلی Docker اجرا می‌شود. گواهی‌های fixture در هر اجرا تازه‌اند. از همان fixture و image مرحلهٔ M3a استفاده کنید.

```sh
make linux
arch=arm64
fixture="$PWD/build/lab/$arch"
install -m 755 "build/linux-$arch/neo-tunnel" "$fixture/neo-tunnel"
python3 tests/m3b_lab.py --image "neo-m3a-systemd:$arch" --fixture "$fixture" --platform "linux/$arch"
python3 tests/m3a_lab.py --image "neo-m3a-systemd:$arch" --fixture "$fixture" --platform "linux/$arch"
```

روی arm64، relay آزمایشگاهی پس از handshake انتها‌به‌انتها بایت‌های پاسخ را قطع کرد. peer پیش از timeout عملیات `ack-lost` را با revision و fence برابر ۱ و یک مجموعه claim روی دیسک داشت. controller در `Unknown` ماند. پس از `SIGKILL` عامل و اجرای دو فرایند تازه، اجازهٔ `Prepare` روی peer موقتاً برداشته شد. فقط `Inspect` همان receipt و claim را بازیابی کرد و snapshot peer بدون تغییر ماند. بازپخش بعدی از یک journal تازه همان receipt سرور را گرفت. گواهی CA-معتبر متعلق به طرف دیگر، incarnation قدیمی، digest تغییریافته، request ID با plan متفاوت و رزروهای هم‌پوشان آزمایش شدند. یک نشست TCP از مسیر HAProxy و FRP در تمام فازها برقرار ماند. آزمون M3a نیز دوباره اجرا شد.

| آزمون M3b | Linux arm64 | Linux amd64 |
| --- | --- | --- |
| Cross-build | موفق | موفق |
| آزمایش دو میزبان با systemd | موفق | اجرا نشد. ساخت image و اجرای باینری در Docker میزبان با `exec format error` متوقف شد. |
| regression آزمایش M3a | موفق | اجرا نشد. همان مانع اجرای amd64 برقرار بود. |

مسیر کنسول به اعتماد کلید امضا، بسته و receipt قابل‌انتقال و replay-safe، و تمرین دو میزبان هنگام قطع کامل مسیر مدیریت نیاز دارد. تغییر incarnation یا pin برای journalهای موجود به رویهٔ کنسولی نیاز دارد.

## فعال‌سازی آنلاین M3c

برای این مرحله یک جفت میزبان Linux با systemd و cgroup v2 آماده کنید. باینری‌های FRP و HAProxy باید root-owned و با SHA-256 ثبت‌شده در inventory باشند. carrier روی IP مشخص ایران و پورتی آزمایشی باز می‌شود. دسترسی شبکه به آن را به peer آزمایش محدود کنید. ingress و مقصد پروب روی loopback هستند. روی ایران، listenerهای رزروشدهٔ نصب قدیمی، از جمله پورت‌هایی که فعلاً باز نیستند، را در `protected_listeners` inventory ثبت کنید.

1. در ایران از inventory مرحلهٔ M3a با شناسهٔ همان کنترل‌کنندهٔ mTLS استفاده کنید. روی peer، inventory در `/etc/neo-tunnel-local/inventory.json` از `version` برابر ۱، `server_id`، `incarnation`، `frpc` با `path` و `sha256`، و `controller` با `node` و `certificate_sha256` تشکیل می‌شود. هویت‌ها و pin باید با تنظیم عامل برابر باشند.
2. روی peer نمونه‌های `neo-provision-executor.socket` و `neo-provision-executor.service` را از پوشهٔ `examples/provision-systemd` نصب کنید. فایل اجرایی سرویس در نمونه `/usr/local/bin/neo-tunnel` است. `systemctl daemon-reload` و `systemctl enable --now neo-provision-executor.socket` را اجرا کنید. عامل مدیریت با کاربر و گروه `neo` اجرا می‌شود. در تنظیم `remote_provisioning` همان عامل، `execute: true` را اضافه کنید و `capabilities`، `prepare`، `inspect`، `activate` و `abort` را در `allow` بگذارید. این حالت برای peer بدون رزرو در journal صرفاً رزرو M3b است. پس از اعمال تنظیمات، عامل را راه‌اندازی مجدد کنید.
3. manifest ایران همان فیلدهای نمونهٔ M3a را دارد و یک بخش `tls` با مسیر مطلق فایل‌های خصوصی `cert`، `key` و `ca` می‌گیرد. در peer، فایل `/etc/neo-tunnel-local/peer/REQUEST.json` را با همان `request_id`، `owner_id`، `generation: 1`، `control`، `proxy_port` و توکن تنظیم کنید. در peer به‌جای `ingress`، آدرس `service` مانند `127.0.0.1:19001` و در `tls` علاوه بر سه فایل، `server_name` مطابق SAN گواهی سرور FRP را بگذارید. فایل‌های manifest و TLS را root-owned با mode 0600 نگه دارید. روی همین پورت مقصد `backhaul-probe serve --listen 127.0.0.1:19001` را اجرا کنید. [راهنمای TLS دوطرفهٔ FRP](https://gofrp.org/en/docs/features/common/network/network-tls/)

روی peer طرح عمومی را تولید کنید. فقط همین JSON را به ایران منتقل کنید.

```sh
sudo neo-tunnel local peer-plan --request example-request > peer-plan.json
```

روی ایران از تنظیم mTLS کنترل‌کنندهٔ M3b با pin همان peer استفاده کنید.

```sh
sudo neo-tunnel tunnel-create start --config controller.json \
  --manifest /etc/neo-tunnel-local/example-request.json --peer-plan peer-plan.json
sudo neo-tunnel tunnel-create status --config controller.json --request example-request
sudo neo-tunnel tunnel-create resume --config controller.json --request example-request
sudo neo-tunnel tunnel-create abort --config controller.json --request example-request
```

- `start` پیش از اثر، intent و رسیدها را ثبت می‌کند. سپس frpc، بعد frps و HAProxy آغاز می‌شوند. `Ready` به شواهد systemd هر دو میزبان و پاسخ صحیح به چالش تصادفی از ورودی آزمایشی نیاز دارد. `status` journal محلی را می‌خواند. `resume` از همان رسیدها استفاده می‌کند و شواهد جاری و پاسخ مقصد را دوباره می‌سنجد.
- `OutcomeUnknown` یا خروج غیرصفر به معنی نیاز به بازسنجی است. `abort` پیش از ثبت `Ready` مجاز است. در جریان لغو، قبل از آزادکردن رزرو، unitها به‌شکل ماندگار mask می‌شوند و نبود job، فرایند و listener تأیید می‌شود. `abort` و `resume` را با همان شناسه تکرار کنید.
- در حالت اجرای M3c، `Prepare` و `Inspect` شواهد عملیات و مشاهدهٔ زنده را می‌دهند. `Activate` و `Abort` به `target` و رسید کامل و به مجوز مستقل همان عملیات نیاز دارند. عامل احراز هویت‌شده درخواست را از سوکت محلی به executor می‌رساند. executor بر اساس هویت ثبت‌شده و manifest خصوصی همان درخواست، فقط واحد FRP تولیدشده را مدیریت می‌کند. frpc خروجی مالک عملیات و unit است و claim ورودی ندارد.

آزمایش M3c از همان fixtureهای M3a به‌همراه باینری `backhaul-probe` استفاده می‌کند.

```sh
install -m 755 "build/linux-$arch/backhaul-probe" "$fixture/backhaul-probe"
python3 tests/m3c_lab.py --image "neo-m3a-systemd:$arch" --fixture "$fixture" --platform "linux/$arch"
```

در آزمایش دو میزبان Linux/systemd arm64، قطع کنترل‌کننده پس از رزرو فقط ایران و گم‌شدن پاسخ‌های `Prepare` و `Activate` با همان دو رسید بازیابی شدند. رسید قدیمی، گواهی CA-معتبر با pin اشتباه و listener خارجی رد شدند. دو اجرای هم‌زمان به همان نتیجه رسیدند. لغو یک job معلق بعد از قطع کنترل‌کننده، mask ماندگار و آزادسازی رزروها را تأیید کرد. نشست TCP قبلی و route map آن طی عملیات دست‌نخورده ماندند. ری‌استارت هر میزبان به‌صورت جداگانه، بازیابی تونل آماده را نشان داد. آزمون‌های M3a و M3b نیز روی arm64 موفق بودند.

ساخت هر دو معماری موفق بود. در Docker این میزبان، اجرای systemd از image amd64 با `exec format error` مسدود شد. آزمون کامل Linux/systemd amd64 به محیط دارای اجرای بومی نیاز دارد.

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
