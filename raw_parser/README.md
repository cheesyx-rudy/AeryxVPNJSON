# AeryxVPN Raw Parser

Отдельный парсер текстовой подписки. Он не запускает JSON-сборку, проверку доступности узлов, DNS/IP-фильтры или дедупликацию.

## Поведение

- Забирает каждый источник из `sources.txt` отдельно.
- Использует тот же HTTP Fetcher, что и основной парсер: стандартные request headers, Happ-совместимый повторный запрос при необходимости, обработку Mos.Hub, переход по подходящим ссылкам HTML и `proxy-providers`.
- Поддерживает URI-источники и узлы из структурированных YAML/JSON-конфигураций, которые основной парсер умеет конвертировать в share URI.
- Сохраняет каждое найденное вхождение. Одинаковые URI, одинаковые имена и повторяющиеся источники не удаляются.
- Выводит только URI, по одному на строку, без JSON и служебных заголовков. Исходные имена после `#` остаются частью URI.
- При пустом результате не затирает предыдущую подписку.

## Источники

Файл `sources.txt` находится рядом с парсером. Формат: одна ссылка на строку.

Для отдельного источника можно задать заголовки через разделитель `|`:

~~~text
https://example.com/subscription | User-Agent: Happ/3.23.0 | Authorization: Bearer ${SOURCE_TOKEN}
~~~

Секреты передавайте через переменные окружения GitHub Actions, не вписывайте токены в публичный файл.

## Запуск локально

Из корня репозитория:

~~~bash
python -m pip install -r requirements.txt
PYTHONPATH=src python raw_parser/parser.py
~~~

По умолчанию результат записывается в `raw_parser/subscription.txt`.

~~~bash
PYTHONPATH=src python raw_parser/parser.py --sources raw_parser/sources.txt --output raw_parser/subscription.txt
~~~

Отдельный workflow `Update Raw Text Subscription` запускает парсер по расписанию раз в 30 минут или вручную через GitHub Actions.
