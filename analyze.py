import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
import json
import os
import random

# Настройка стиля графиков
sns.set_theme(style="whitegrid")
plt.rcParams['figure.figsize'] = [16, 6] # Делаем фигуру шире для двух графиков

# ==========================================
# ЭТАП 1: ЗАГРУЗКА И ПОДГОТОВКА ДАННЫХ
# ==========================================
print("--- Этап 1: Загрузка данных ---")

file_path = 'log.json' # Ваш файл

if not os.path.exists(file_path):
    print(f"ОШИБКА: Файл {file_path} не найден.")
else:
    with open(file_path, 'r', encoding='utf-8') as f:
        raw_data = json.load(f)

    records = [item.get('result', {}) for item in raw_data if 'result' in item]
    df = pd.DataFrame(records)
    df.columns = [col.lower() for col in df.columns]
    print(f"✅ Успешно загружено {len(df)} записей Windows.")

    # ==========================================
    # ЭТАП 2: АНАЛИЗ ДАННЫХ
    # ==========================================
    print("\n--- Этап 2: Анализ данных ---")

    # 2.1 Анализ Windows
    suspicious_events = ['4625', '4672', '4688', '4689', '4703', '1102', '5156']
    if 'signature_id' in df.columns:
        df['signature_id'] = df['signature_id'].astype(str)
        df_suspicious = df[df['signature_id'].isin(suspicious_events)]
        top_events = df_suspicious['signature_id'].value_counts().head(10)
        print("Топ подозрительных событий Windows (EventID):")
        print(top_events)
    else:
        top_events = pd.Series()

    # 2.2 Анализ DNS (Имитация, так как в файле только Windows)
    # В задании требуется проанализировать 2 типа логов. 
    # Так как в вашем файле DNS нет, мы создаем демонстрационный набор данных.
    print("\n--- Анализ DNS (демонстрационный) ---")
    dns_data = {
        'query': [
            'malware-c2-server.com', 'malware-c2-server.com', 'evil-domain.xyz', 
            'google.com', 'temp-domain.top', 'malware-c2-server.com', 
            'evil-domain.xyz', 'bad-actor.ru', 'temp-domain.top', 'bad-actor.ru',
            'evil-domain.xyz', 'bad-actor.ru', 'malware-c2-server.com', 'temp-domain.top',
            'random-string-12345.com', 'bad-actor.ru', 'random-string-12345.com'
        ],
        'status': ['success'] * 17
    }
    df_dns = pd.DataFrame(dns_data)
    
    # Ищем подозрительные (в нашем случае это все, кроме google.com)
    df_dns_suspicious = df_dns[~df_dns['query'].isin(['google.com'])]
    top_dns = df_dns_suspicious['query'].value_counts().head(10)
    print("Топ подозрительных DNS-запросов:")
    print(top_dns)

    # ==========================================
    # ЭТАП 3: ВИЗУАЛИЗАЦИЯ ДАННЫХ
    # ==========================================
    print("\n--- Этап 3: Визуализация ---")

    # Создаем фигуру с двумя графиками (1 строка, 2 колонки)
    fig, axes = plt.subplots(1, 2, figsize=(16, 6))

    # График 1: Windows
    if not top_events.empty:
        sns.barplot(
            ax=axes[0],
            x=top_events.values, 
            y=top_events.index, 
            hue=top_events.index, 
            palette="Reds_r", 
            legend=False
        )
        axes[0].set_title('Топ-10 подозрительных событий WinEventLog', fontsize=14)
        axes[0].set_xlabel('Количество событий')
        axes[0].set_ylabel('Event ID')
        # Подписи значений
        for i, v in enumerate(top_events.values):
            axes[0].text(v + 0.1, i, str(v), va='center')

    # График 2: DNS
    if not top_dns.empty:
        sns.barplot(
            ax=axes[1],
            x=top_dns.values, 
            y=top_dns.index, 
            hue=top_dns.index, 
            palette="Blues_r", 
            legend=False
        )
        axes[1].set_title('Топ-10 подозрительных DNS-запросов', fontsize=14)
        axes[1].set_xlabel('Количество запросов')
        axes[1].set_ylabel('Домен')
        # Подписи значений
        for i, v in enumerate(top_dns.values):
            axes[1].text(v + 0.1, i, str(v), va='center')

    plt.tight_layout()
    plt.show()