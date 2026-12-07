# ДЗ 11 — анализ логов botsv1 (WinEventLog + DNS)
# Гаврюсев Сергей Юрьевич
# Основной скрипт работы; наглядный прогон с графиками — в botsv1_analysis.ipynb
# Запуск: python botsv1_analysis.py  (данные: botsv1.json рядом со скриптом)
# На выходе: топ-10 подозрительных событий + графики top10_suspicious.png, dns_by_client.png

import json                                  # читаем JSON-выгрузку из Splunk
import re                                    # регулярки для DGA-детекта доменов
import pandas as pd                          # таблицы и группировки
import matplotlib.pyplot as plt              # сами графики
import seaborn as sns                        # графики в seaborn (по условию ДЗ)

sns.set_theme(style='whitegrid')             # единый стиль графиков
plt.rcParams['figure.dpi'] = 110             # нормальное разрешение на выходе

# --- Загрузка данных -----------------------------------------------------------

with open('botsv1.json', encoding='utf-8') as f:      # выгрузка Splunk: массив объектов
    raw = json.load(f)                                 # с одним полезным ключом result

df = pd.json_normalize([rec['result'] for rec in raw]) # разворачиваем result в таблицу
print('Всего записей:', len(df))

# --- Разделение логов ----------------------------------------------------------

is_dns = df['LogName'] == 'DNS'              # DNS-логи помечены отдельным LogName
dns = df[is_dns].copy()                      # отдельно DNS-запросы
win = df[~is_dns].copy()                     # отдельно Windows Security
print('WinEventLog:', len(win), '| DNS:', len(dns))

# --- Приведение времени к датам --------------------------------------------------

# В выгрузке Windows-событий время разложено по полям date_* — собираем из них Timestamp
def to_datetime(row):
    months = {'january':1,'february':2,'march':3,'april':4,'may':5,'june':6,
              'july':7,'august':8,'september':9,'october':10,'november':11,'december':12}
    try:                                        # кривые строки -> NaT, не падение
        return pd.Timestamp(int(row['date_year']), months[str(row['date_month']).lower()],
                            int(row['date_mday']), int(row['date_hour']),
                            int(row['date_minute']), int(row['date_second']))
    except (KeyError, ValueError):
        return pd.NaT

for d in (win, dns):                          # единое поле времени у обоих логов
    d['TimeCreated'] = d.apply(to_datetime, axis=1)

win['EventID'] = pd.to_numeric(win['EventCode'], errors='coerce')  # EventCode -> числа
win = win.dropna(subset=['EventID', 'TimeCreated'])                # без даты/id не работает
dns['TimeCreated'] = dns['TimeCreated'].fillna(pd.to_datetime(dns['_time'], errors='coerce', utc=True))
dns = dns.dropna(subset=['QueryName'])                              # без имени запроса смысла нет

# --- Что вообще есть в логах ------------------------------------------------------

print('Все EventID в логе:')
print(win['EventID'].value_counts())           # сводка по кодам событий

# --- Подозрительные события Windows ------------------------------------------------

# События, заслуживающие внимания аналитика ИБ:
# 4624 — успешный вход (нет 4625 неудачных в выборке, смотрим сами входы)
# 4656 — запрос дескриптора/доступа к объекту
# 4688/4689 — создание/завершение процесса
# 4703 — изменение привилегий (token right adjustment)
suspicious_ids = [4624, 4656, 4688, 4689, 4703]
win_susp = win[win['EventID'].isin(suspicious_ids)].copy()

event_names = {                               # подписи кодов для отчёта
    4624: 'Успешный вход',
    4656: 'Запрос доступа к объекту',
    4688: 'Создание процесса',
    4689: 'Завершение процесса',
    4703: 'Изменение прав (привилегии)',
}
win_counts = win_susp['EventID'].value_counts().rename(
    lambda x: f'{x} — {event_names.get(int(x), "?")}')
print('Подозрительные события WinEventLog:')
print(win_counts)

# --- Подозрительные DNS-запросы ----------------------------------------------------

def is_dga_like(name: str) -> bool:
    """Домен выглядит как случайный набор символов (DGA-малварь)."""
    label = name.split('.')[0]               # берём самое левое имя
    if len(label) < 6:                       # короткие не считаем
        return False
    letters = re.sub(r'[^a-z]', '', label.lower())
    digits = sum(c.isdigit() for c in label) # цифры внутри имени — плохой признак
    vowels = sum(c in 'aeiouy' for c in letters)
    return digits >= 2 or (len(letters) >= 6 and vowels / len(letters) < 0.25)

def subdomain_depth(name: str) -> int:       # глубина поддомена: c2.evil.com -> 1
    return name.count('.') - 1

dns['domain_length'] = dns['QueryName'].str.len()          # длина имени
dns['subdomain_depth'] = dns['QueryName'].apply(subdomain_depth)
dns['dga_like'] = dns['QueryName'].apply(is_dga_like)      # DGA-детект
# отдельный признак: явный маркер C2-инфраструктуры в левом поддомене (c2.*)
dns['c2_marker'] = dns['QueryName'].str.lower().str.match(r'^c[2d]\.')
dns['suspicious'] = ((dns['domain_length'] > 30) | (dns['subdomain_depth'] >= 2)
                     | dns['dga_like'] | dns['c2_marker'])

# --- Итоги -------------------------------------------------------------------------

print('Всего DNS-запросов:', len(dns))
print('Подозрительных:', int(dns['suspicious'].sum()))
print(dns[dns['suspicious']][['QueryName', 'ClientIP']].drop_duplicates())

# Объединённый топ-10 подозрительного из обоих логов
win_part = win_counts.rename('Событие').reset_index()
win_part.columns = ['label', 'count']
win_part['source'] = 'WinEventLog'

dns_part = (dns[dns['suspicious']]['QueryName'].value_counts().head(10)  # только подозрительные
            .rename_axis('label').reset_index(name='count'))
dns_part['source'] = 'DNS'
top10 = pd.concat([win_part, dns_part]).sort_values('count', ascending=False).head(10)

plt.figure(figsize=(11, 6))
sns.barplot(data=top10, x='count', y='label', hue='source',
            palette={'WinEventLog': '#4C72B0', 'DNS': '#DD8452'}, dodge=False)
plt.title('Топ-10 подозрительных событий (WinEventLog + DNS, набор botsv1)')
plt.xlabel('Количество событий')
plt.ylabel('Событие')
plt.legend(title='Тип лога')
plt.tight_layout()
plt.savefig('top10_suspicious.png', bbox_inches='tight')
plt.close()

# Дополнительно: распределение подозрительных DNS-запросов по клиентам
plt.figure(figsize=(9, 5))
sns.countplot(data=dns[dns['suspicious']], y='ClientIP', hue='suspicious',
              palette='Set2')
plt.title('Подозрительные DNS-запросы по клиентским IP')
plt.xlabel('Количество запросов')
plt.ylabel('Client IP')
plt.tight_layout()
plt.savefig('dns_by_client.png', bbox_inches='tight')
plt.close()

print('Графики сохранены: top10_suspicious.png, dns_by_client.png')
