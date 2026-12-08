# AfterLife Vault — Backend geliştirme

Depo: https://github.com/Meliketmz/AfterLifeVault-Backend

Dal: `feature/auth-jwt`

```powershell
git clone --branch feature/auth-jwt https://github.com/Meliketmz/AfterLifeVault-Backend.git
Set-Location AfterLifeVault-Backend
git pull --ff-only origin feature/auth-jwt
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pip install -r requirements-test.txt pytest
```

Docker Desktop'ta ayrı PostgreSQL 17 konteyneri başlatın. Aşağıdaki parola sadece yeni, yerel test konteyneri içindir.

```powershell
docker run --name alv-dev-pg -d -p 127.0.0.1:55432:5432 -e POSTGRES_PASSWORD=synthetic-dev-only -e POSTGRES_DB=afterlife_auth_test postgres:17
docker exec alv-dev-pg pg_isready -U postgres -d afterlife_auth_test
Copy-Item .env.example .env
```

`.env` dosyasında yalnızca yerel DSN'yi `DATABASE_URL` alanına yazın. Bu örneğin DSN'si `postgresql://postgres:synthetic-dev-only@127.0.0.1:55432/afterlife_auth_test` olur. `DATABASE_URL_POOLED` boş kalabilir. JWT ve e-posta doğrulama için birbirinden farklı geliştirme sırları oluşturun. Yerel testler sahte posta göndericisini kullanır. Gerçek Brevo anahtarı tanımlamaya gerek yoktur.

```powershell
$env:DATABASE_URL = 'postgresql://postgres:synthetic-dev-only@127.0.0.1:55432/afterlife_auth_test'
$env:DATABASE_URL_POOLED = $env:DATABASE_URL
.\.venv\Scripts\python.exe -B init_db.py
.\.venv\Scripts\python.exe -m uvicorn main:app --host 127.0.0.1 --port 8000
```

İkinci PowerShell penceresinde, aynı depo klasöründen izole testleri çalıştırın.

```powershell
$env:AFTERLIFE_TEST_DATABASE_URL='postgresql://postgres:synthetic-dev-only@127.0.0.1:55432/afterlife_auth_test'
$env:PYTHON_DOTENV_DISABLED='1'
.\.venv\Scripts\python.exe -B -m pytest -q
```

`http://127.0.0.1:8000/health` masaüstünden basit süreç kontrolü içindir. Android yalnız HTTPS kabul eder. Emülatörü bağlamak için [izole HTTPS provası](README_VAULT_TESTS.md) ve ADB reverse adımlarını kullanın. Emanet yükleme kapısı normal backend'de kapalıdır. Test fixture'ı yalnızca sentetik verilerle geçici açar. Yerel demo sunucuya erişim izni vermez. Render'daki canlı özellikler dağıtılan backend sürümüne ve uygulanan şemaya bağlıdır.

Zamanlayıcı workflow'unun manuel işi izole PostgreSQL kullanır. Zamanlanmış iş onaylı commit ve açık etkinleştirme değişkenine bağlıdır. Yerel geliştirme için GitHub veya production sırları gerekmez.
