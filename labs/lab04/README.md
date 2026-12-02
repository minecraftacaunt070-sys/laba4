# ЛР №4. NVD API та автоматизоване тестування

Консольна утиліта шукає запис CVE в NVD CVE API 2.0 (або в локальному JSON),
застосовує правило свого варіанта і друкує JSON-звіт.

## Встановлення

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt    # requests, pytest, ruff
```

Перевірено з Python 3.12+, requests 2.34.2, pytest 9.1.1, ruff 0.16.9.

## Варіант

Номер береться з `shared/student.py` (`VARIANT_NUMBER`, ціле 1–15).
Варіант N: `score >= T` **і** `cvssData[field] == expected` в одній вибраній оцінці CVSS v3.1.
<!-- Впишіть свій рядок, напр.: Варіант 1: поріг 7.0, attackVector == NETWORK -->

## Запуск (з кореня репозиторію)

Локально, без мережі:

```bash
python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json
```

Один запит до NVD:

```bash
python -m labs.lab04.main --cve CVE-2021-44228
```

Необов'язковий ключ: змінна середовища `NVD_API_KEY` (передається в заголовку `apiKey`,
у файли проєкту не записується).

Коди завершення: `0` — звіт сформовано (зокрема `not_found`, `insufficient_data`);
`1` — помилка отримання, читання чи перевірки даних; `2` — неправильні аргументи або варіант.

## Формат звіту

`cve_id`, `variant`, `description`, `vuln_status`, `cvss_version`, `score`, `score_source`,
`vector`, `rule` (`threshold`, `field`, `expected`), `observed`, `decision`.

`decision`: `not_found` → `rejected` → `insufficient_data` → `review` / `other`
(перевіряються в такому порядку).

## Перевірка

```bash
python -m pytest labs/lab04/tests -q
ruff check labs/lab04
ruff format --check labs/lab04
```

Тести не звертаються до мережі: `tests/conftest.py` забороняє запити Requests
і видаляє `NVD_API_KEY` перед кожним тестом.
