# ДЗ 11: анализ логов WinEventLog и DNS (набор botsv1)

Автор: Гаврюсев Сергей Юрьевич

Анализ логов Windows и DNS: поиск подозрительных событий, визуализация топ-10.

## Состав

- `botsv1_analysis.py` — основной скрипт (загрузка, нормализация, детект подозрительных, графики)
- `botsv1_analysis.ipynb` — тот же анализ в виде ноутбука (наглядный прогон с графиками в ячейках)
- `botsv1.json` — исходные логи (выгрузка Splunk, 38 событий: 35 Windows + 3 DNS)
- `top10_suspicious.png` — итоговый график топ-10 подозрительных событий
- `dns_by_client.png` — подозрительные DNS-запросы по клиентским IP

## Запуск

```bash
uv venv .venv
uv pip install --python .venv/bin/python pandas matplotlib seaborn
.venv/bin/python botsv1_analysis.py
```

Библиотеки: pandas, matplotlib, seaborn (по условию ДЗ).

## Краткие выводы

- WinEventLog: 4703 (изменение привилегий), 4689/4688 (процессы), 4624 (входы), 4656 (доступ к объекту).
- DNS: домены `ajd92jd9d.com` и `c2.maliciousdomain.com` подозрительны (DGA-подобный вид, C2-маркер), запросы с рабочих станций 192.168.1.77 и 192.168.1.88.
