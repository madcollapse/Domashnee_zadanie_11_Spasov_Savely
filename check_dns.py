import pandas as pd
import json

# Загружаем ваш файл
with open('log.json', 'r', encoding='utf-8') as f:
    raw_data = json.load(f)

# Извлекаем данные
records = [item.get('result', {}) for item in raw_data if 'result' in item]
df = pd.DataFrame(records)
df.columns = [col.lower() for col in df.columns]

# Ищем DNS-логи по ключевым словам
dns_logs = df[df['sourcetype'].str.contains('dns', case=False, na=False) | 
              df['index'].str.contains('dns', case=False, na=False) |
              df['object'].str.contains('dns', case=False, na=False)]

print(f"Найдено DNS-записей: {len(dns_logs)}")
if len(dns_logs) > 0:
    print("Вот примеры:")
    print(dns_logs[['sourcetype', 'name', 'query']].head())
else:
    print("DNS-логи в этом файле не найдены.")