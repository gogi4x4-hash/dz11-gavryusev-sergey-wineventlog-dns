# ДЗ 11 — анализ логов botsv1 (Python для аналитика ИБ)
# Гаврюсев Сергей Юрьевич
# Скрипт-версия ноутбука botsv1_analysis.ipynb (то же самое, без вывода графиков в ячейки)
# Запуск: python botsv1_analysis.py  (графика сохранится в top10.png и dns_clients.png)

#% cell 1
import json
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns

sns.set_theme(style='whitegrid')
plt.rcParams['figure.dpi'] = 110

#% cell 2
with open('botsv1.json', encoding='utf-8') as f:
    raw = json.load(f)

df = pd.json_normalize([rec['result'] for rec in raw])
print('Всего записей:', len(df))

#% cell 3
# Делим логи по типу источника
is_dns = df.get('LogName', pd.Series(dtype=str)) == 'DNS'
dns = df[is_dns].copy()
win = df[~is_dns].copy()
print('WinEventLog:', len(win), '| DNS:', len(dns))

#% cell 4
def to_datetime(row):
    months = {'january':1,'february':2,'march':3,'april':4,'may':5,'june':6,
              'july':7,'august':8,'september':9,'october':10,'november':11,'december':12}
    try:
        return pd.Timestamp(int(row['date_year']), months[str(row['date_month']).lower()],
                            int(row['date_mday']), int(row['date_hour']),
                            int(row['date_minute']), int(row['date_second']))
    except (KeyError, ValueError):
        return pd.NaT

for d in (win, dns):
    d['TimeCreated'] = d.apply(to_datetime, axis=1)

win['EventID'] = pd.to_numeric(win['EventCode'], errors='coerce')
win = win.dropna(subset=['EventID', 'TimeCreated'])
dns['TimeCreated'] = dns['TimeCreated'].fillna(pd.to_datetime(dns['_time'], errors='coerce', utc=True))
dns = dns.dropna(subset=['QueryName'])
win[['TimeCreated', 'EventID', 'ComputerName']].head()

#% cell 5
print('Все EventID в логе:')
print(win['EventID'].value_counts())

#% cell 6
# События, заслуживающие внимания аналитика ИБ
suspicious_ids = [4624, 4656, 4688, 4689, 4703]
win_susp = win[win['EventID'].isin(suspicious_ids)].copy()

event_names = {
    4624: 'Успешный вход',
    4656: 'Запрос доступа к объекту',
    4688: 'Создание процесса',
    4689: 'Завершение процесса',
    4703: 'Изменение прав (привилегии)',
}
win_counts = win_susp['EventID'].value_counts().rename(
    lambda x: f'{x} — {event_names.get(int(x), "?")}')
win_counts

#% cell 7
import re

def is_dga_like(name: str) -> bool:
    """Домен выглядит как случайный набор символов (DGA)."""
    label = name.split('.')[0]
    if len(label) < 6:
        return False
    letters = re.sub(r'[^a-z]', '', label.lower())
    # у случайного набора мало гласных и много цифр/согласных подряд
    digits = sum(c.isdigit() for c in label)
    vowels = sum(c in 'aeiouy' for c in letters)
    return digits >= 2 or (len(letters) >= 6 and vowels / len(letters) < 0.25)

def subdomain_depth(name: str) -> int:
    return name.count('.') - 1

dns['domain_length'] = dns['QueryName'].str.len()
dns['subdomain_depth'] = dns['QueryName'].apply(subdomain_depth)
dns['dga_like'] = dns['QueryName'].apply(is_dga_like)
dns['suspicious'] = (dns['domain_length'] > 30) | (dns['subdomain_depth'] >= 2) | dns['dga_like']

dns[['QueryName', 'QueryType', 'ClientIP', 'domain_length', 'subdomain_depth',
     'dga_like', 'suspicious']]

#% cell 8
dns_counts = dns['QueryName'].value_counts()
susp_dns = dns[dns['suspicious']]
print('Всего DNS-запросов:', len(dns))
print('Подозрительных:', len(susp_dns))
susp_dns[['QueryName', 'ClientIP', 'domain_length', 'dga_like']]

#% cell 9
# Собираем объединённый рейтинг подозрительных событий
win_part = win_counts.rename('Событие').reset_index()
win_part.columns = ['label', 'count']
win_part['source'] = 'WinEventLog'

dns_part = (dns['QueryName'].value_counts().head(10)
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
plt.show()

#% cell 10
# Дополнительно: распределение подозрительных DNS-запросов по клиентам
plt.figure(figsize=(9, 5))
sns.countplot(data=dns[dns['suspicious']], y='ClientIP', hue='suspicious',
              palette='Set2')
plt.title('Подозрительные DNS-запросы по клиентским IP')
plt.xlabel('Количество запросов')
plt.ylabel('Client IP')
plt.tight_layout()
plt.savefig('dns_by_client.png', bbox_inches='tight')
plt.show()
