# ЛР №4 — Інтеграція з NVD CVE API та автоматизоване тестування (варіант 10)

Консольна утиліта шукає запис CVE у National Vulnerability Database (NVD CVE API 2.0),
перевіряє структуру відповіді, вибирає оцінку CVSS v3.1 і формує JSON-звіт за правилом
варіанта. Є локальний режим (читання збереженої відповіді з файла без мережі).

## Правило варіанта 10

| Поріг T | Поле `cvssData` | Очікуване значення |
|---|---|---|
| `6.0` | `privilegesRequired` | `LOW` |

`decision = "review"`, якщо `baseScore >= 6.0` **і** `privilegesRequired == "LOW"` у тій самій
вибраній оцінці; інакше — `"other"` (за умови, що даних достатньо).

`privilegesRequired` (PR) описує рівень привілеїв, які зловмисник повинен мати **до** атаки:
`NONE` — не потрібні, `LOW` — базові права звичайного користувача, `HIGH` — адміністративні.
Правило відбирає для ручного огляду вразливості із суттєвою оцінкою, які експлуатуються
від імені звичайного автентифікованого користувача.

## Встановлення

З кореня репозиторію, в активованому віртуальному середовищі (Python 3.12+):

```bash
pip install -r requirements.txt
```

Номер варіанта береться з `shared/student.py` (`VARIANT_NUMBER = 10`).

## Запуск

Локальний режим (без мережевих запитів):

```bash
python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json
```

Запит до NVD (один ручний запит; ключ необов'язковий):

```bash
python -m labs.lab04.main --cve CVE-2021-44228
```

Якщо є ключ NVD API, задайте його лише через змінну середовища — він передається в
HTTP-заголовку `apiKey`, а не в URL, і ніде не виводиться:

```bash
export NVD_API_KEY="ваш-ключ"
```

Аргументи:

- `--cve` — обов'язковий, повний збіг із `CVE-[0-9]{4}-[0-9]{4,}` (регістр має значення);
- `--input` — шлях до UTF-8 JSON-файла з відповіддю NVD; якщо задано, мережа не використовується.

Коди завершення: `0` — звіт сформовано (зокрема `not_found`, `insufficient_data`),
`1` — помилка отримання, читання або перевірки даних, `2` — неправильні аргументи або номер варіанта.
Звіт виводиться у stdout, повідомлення про помилки — у stderr.

## Формат звіту

```json
{
  "cve_id": "CVE-2099-10001",
  "variant": 10,
  "description": "Synthetic vulnerability for offline API testing.",
  "vuln_status": "Analyzed",
  "cvss_version": "3.1",
  "score": 9.8,
  "score_source": "nvd@nist.gov",
  "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
  "rule": {"threshold": 6.0, "field": "privilegesRequired", "expected": "LOW"},
  "observed": "NONE",
  "decision": "other"
}
```

Стани `decision` (у порядку перевірки): `not_found` → `rejected` → `insufficient_data` →
`review` → `other`. Стани `other` та `insufficient_data` не означають, що вразливість безпечна.

Вибір оцінки: перша з `metrics.cvssMetricV31` з `type == "Primary"`, інакше перша у списку.
Інші версії CVSS не аналізуються, оцінка з вектора не перераховується.

## Структура

| Файл | Призначення |
|---|---|
| `main.py` | аргументи, `load_response()`, виклик функцій, повідомлення, коди завершення |
| `api_client.py` | `build_headers()`, `fetch_response()` — один GET-запит |
| `analysis.py` | `extract_record()`, `build_report()` — перевірка даних і правило варіанта |
| `data/nvd_sample.json` | синтетична відповідь NVD (CVE-2099-10001) |
| `tests/` | тести аналізу, клієнта та CLI |

## Тести та стиль коду

```bash
python -m pytest labs/lab04/tests -q
ruff check labs/lab04
ruff format --check labs/lab04
```

Фікстура `isolated_environment` у `tests/conftest.py` забороняє справжні запити Requests і
прибирає змінну `NVD_API_KEY` перед кожним тестом, тому тести не звертаються до мережі.
