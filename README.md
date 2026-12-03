# CyberFusion — Gate 5.1.2 PostgreSQL Role Correction & Verification

بوابة التنفيذ الأولى للمشروع: تأسيس المستودع، اتصال PostgreSQL محدود الصلاحيات، قاعدة البيانات، المصادقة بالجلسات، RBAC، ومحرك تعريف/مطابقة النطاق.

> هذه قاعدة تنفيذية أولية وليست منصة الفحص الأمني مكتملة. لا توجد في هذه المرحلة أداة Nmap أو Nuclei أو ZAP متصلة، ولا يوجد Worker ينفذ عمليات على أهداف. محرك Scope الحالي يتحقق من الصيغة والمطابقة المنطقية فقط؛ ضوابط DNS pinning وNetwork Egress Enforcement مطلوبة قبل تشغيل أي أداة في Gate لاحق.

## المتطلبات

- Python 3.13.x
- Docker + Docker Compose v2
- Git

## إعداد الأسرار المحلية

انسخ القالب:

```bash
# Windows PowerShell: Copy-Item .env.example .env
# Linux / macOS:
cp .env.example .env
```

أنشئ ثلاث كلمات مرور مستقلة، كل واحدة 64 خانة hex:

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

شغّل الأمر ثلاث مرات وضع القيم في:

- `POSTGRES_BOOTSTRAP_PASSWORD`
- `DB_MIGRATOR_PASSWORD`
- `DB_APP_PASSWORD`

يجب أن تكون القيم مختلفة. خدمة Compose تبني عناوين الاتصال من هذه القيم تلقائيًا. عند تشغيل Python/Alembic مباشرة على الجهاز المضيف بدل Compose، حدّث `DATABASE_URL` بكلمة مرور `DB_APP_PASSWORD` و`MIGRATION_DATABASE_URL` بكلمة مرور `DB_MIGRATOR_PASSWORD`.

لا ترسل ملف `.env` أو محتوياته إلى أي شخص، ولا ترفع الملف إلى Git.

## تشغيل البيئة المحلية الموصى بها

من مجلد المشروع:

```bash
# Windows PowerShell
.\scripts\validate-gate51.ps1

# Linux / macOS
bash scripts/validate-gate51.sh
```

يقوم التحقق ببناء وتشغيل PostgreSQL ثم خدمة migrations ثم API، ويتأكد من جاهزية قاعدة البيانات، ويطبق Alembic، ويزرع RBAC باستخدام حساب الترحيلات، ثم يراجع صلاحيات قاعدة البيانات والـTriggers. حساب API التشغيلي لا يملك صلاحيات تعديل تعريفات الأدوار والصلاحيات.

بعد نجاح التحقق، أنشئ حساب المسؤول تفاعليًا:

```bash
docker compose exec api python -m app.cli create-admin
```

افتح وثائق API على `http://127.0.0.1:8000/docs`، وفحص الجاهزية على `http://127.0.0.1:8000/health/ready`.

### أدوار قاعدة البيانات

- `cf_bootstrap`: تهيئة PostgreSQL فقط؛ لا يتصل به API.
- `cf_migrator`: تشغيل Alembic ومنح صلاحيات التطبيق؛ ليس superuser.
- `cf_app`: حساب API محدود الصلاحيات؛ لا يستطيع إنشاء الجداول ولا تعديل/حذف سجلات Audit وJob Events وScope Snapshots.

الـAPI لا يستخدم حساب bootstrap أو migration. خدمة `migrate` تنفذ الترحيلات قبل بدء API.

### تخزين قاعدة البيانات

يستخدم Compose volume جديدًا باسم `cyberfusion_pgdata_v2` لعزل إعداد الأدوار الجديد عن أي volume قديم. لا تستخدم `docker compose down -v` إلا إذا كنت تقصد حذف بيانات قاعدة البيانات المحلية نهائيًا.

## المصادقة

- اسم المستخدم وكلمة المرور يرسلان إلى `POST /api/v1/auth/login`.
- كلمة المرور تُخزن باستخدام Argon2id عبر `argon2-cffi`.
- يصدر الخادم Cookie جلسة عشوائية عالية الإنتروبيا، ويخزن SHA-256 token hash فقط.
- Cookie هي `HttpOnly`، ويجب تفعيل `SESSION_COOKIE_SECURE=true` خلف HTTPS في بيئة الإنتاج.
- يعيد Login قيمة CSRF token في JSON؛ يجب إرسالها في ترويسة `X-CSRF-Token` للطلبات التي تغير الحالة.
- يرفض Login طلبات المتصفح التي تحمل `Origin` مختلفًا أو `Sec-Fetch-Site: cross-site`؛ عملاء API غير المتصفحية يمكنهم عدم إرسال `Origin`.
- لا يصدر JWT للمتصفح في هذا الـMVP.

## RBAC الأولي

- `ADMIN`: إدارة النظام واعتماد/إلغاء النطاقات.
- `ANALYST`: إنشاء نطاقات وقراءة/التحقق من نطاقاته فقط.
- `AUDITOR`: قراءة النطاقات وسجل التدقيق دون تشغيل أو تعديل.
- يعتمد تفعيل النطاق من مسؤول مختلف عن منشئه (two-person approval)؛ لا يستطيع المالك اعتماد نطاقه بنفسه.

تُزرع الأدوار والصلاحيات تلقائيًا بواسطة خدمة `migrate` باستخدام حساب `cf_migrator` قبل تشغيل API. لا توجد كلمة مرور Admin افتراضية. ينشأ المسؤول تفاعليًا باستخدام `docker compose exec api python -m app.cli create-admin`؛ ويستخدم هذا الأمر حساب `cf_app` لإنشاء المستخدم فقط.

## Scope Engine

يدعم حاليًا:

- `IP`: عنوان IP محدد.
- `CIDR`: شبكة IPv4 أو IPv6.
- `HOSTNAME`: اسم مضيف مطابق تمامًا.
- `DOMAIN`: النطاق المطابق تمامًا؛ السماح بالنطاقات الفرعية يتطلب `constraints.include_subdomains=true`.
- `URL`: scheme + host + port + path prefix مع منع userinfo وfragment وpath traversal والـencoded separators.

المحرك لا يحل DNS ولا يثبت عناوين DNS ولا يفرض قواعد egress على مستوى الشبكة. وهو لا يسمح بمطابقة URL على HOSTNAME/IP/CIDR إلا إذا احتوت constraints على allowed_ports صريحة. لذلك لا يجوز استخدام نتيجة `ALLOW` الحالية لتشغيل أدوات حتى يتم تنفيذ ضوابط Gate الخاصة بالـWorker والشبكة.

## API مختصر

- `GET /health/live`
- `GET /health/ready`
- `POST /api/v1/auth/login`
- `POST /api/v1/auth/logout`
- `GET /api/v1/auth/me`
- `POST /api/v1/scopes`
- `GET /api/v1/scopes`
- `GET /api/v1/scopes/{scope_id}`
- `POST /api/v1/scopes/{scope_id}/validate`
- `POST /api/v1/scopes/{scope_id}/activate` (ADMIN)
- `POST /api/v1/scopes/{scope_id}/revoke` (ADMIN)

## ملاحظات تنفيذية

1. لا توجد آلية إنشاء جداول تلقائي عند تشغيل التطبيق؛ Alembic هو مصدر تغييرات المخطط.
2. لا تضع أسرارًا في Git. استخدم `.env` محليًا ولا ترفعه.
3. لا تستخدم حساب `cf_bootstrap` أو `cf_migrator` لتشغيل API؛ الحساب التشغيلي هو `cf_app`.
4. لا تفتح PostgreSQL على واجهة عامة؛ Compose يربطه بـ127.0.0.1 فقط.
5. لا تضف Tool execution قبل استكمال DNS pinning، Network Egress Enforcement، Worker isolation، وExecution Manifest verification.

## بنية المستودع

```text
app/
  api/routes/       # HTTP routes
  core/             # Settings and security primitives
  db/               # SQLAlchemy base/session
  models/            # Persistence models
  schemas/           # Pydantic request/response contracts
  security/          # RBAC and scope matching
  services/          # Business logic and audit
migrations/          # Alembic migrations
 tests/              # Unit and API tests
 docs/               # Decisions and Gate notes
```
