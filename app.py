import streamlit as st
import numpy as np
import matplotlib.pyplot as plt
import skfuzzy as fuzz
from skfuzzy import control as ctrl

# =====================================================
# Настройка страницы
# =====================================================
st.set_page_config(
    page_title="Нечеткая модель оценки веб-сервиса",
    page_icon="📊",
    layout="wide"
)

st.title("Нечеткая модель оценки веб-сервиса")
st.markdown("""
Система использует **алгоритм Мамдани** (нечеткую логику) для оценки качества веб-сервиса.
Входные параметры: нагрузка сервера, время отклика, доля подозрительных запросов и наличие SSL.
""")

# =====================================================
# 1. Инициализация нечетких переменных (Scikit-Fuzzy)
# =====================================================

# Входные переменные
load = ctrl.Antecedent(np.arange(0, 101, 1), 'load')
response = ctrl.Antecedent(np.arange(0, 11, 0.1), 'response')
suspicious = ctrl.Antecedent(np.arange(0, 101, 1), 'suspicious')

# Выходные переменные
quality = ctrl.Consequent(np.arange(0, 101, 1), 'quality')
threat = ctrl.Consequent(np.arange(0, 101, 1), 'threat')

# Функции принадлежности для нагрузки
load['низкая'] = fuzz.trimf(load.universe, [0, 0, 50])
load['средняя'] = fuzz.trimf(load.universe, [30, 50, 70])
load['высокая'] = fuzz.trimf(load.universe, [50, 100, 100])

# Функции принадлежности для времени отклика
response['быстрое'] = fuzz.trimf(response.universe, [0, 0, 2])
response['нормальное'] = fuzz.trimf(response.universe, [1, 3, 5])
response['медленное'] = fuzz.trimf(response.universe, [3, 10, 10])

# Функции принадлежности для подозрительных запросов
suspicious['низкая'] = fuzz.trimf(suspicious.universe, [0, 0, 30])
suspicious['средняя'] = fuzz.trimf(suspicious.universe, [20, 50, 80])
suspicious['высокая'] = fuzz.trimf(suspicious.universe, [70, 100, 100])

# Функции принадлежности для качества
quality['низкое'] = fuzz.trimf(quality.universe, [0, 0, 40])
quality['среднее'] = fuzz.trimf(quality.universe, [20, 50, 80])
quality['высокое'] = fuzz.trimf(quality.universe, [60, 100, 100])

# Функции принадлежности для уровня угрозы
threat['низкий'] = fuzz.trimf(threat.universe, [0, 0, 45])
threat['средний'] = fuzz.trimf(threat.universe, [25, 50, 75])
threat['высокий'] = fuzz.trimf(threat.universe, [55, 100, 100])

# =====================================================
# 2. База правил (Мамдани)
# =====================================================

# Правила для качества (9 правил)
rule1 = ctrl.Rule(load['высокая'] & response['медленное'], quality['низкое'])
rule2 = ctrl.Rule(load['средняя'] & response['медленное'], quality['низкое'])
rule3 = ctrl.Rule(load['низкая'] & response['медленное'], quality['среднее'])
rule4 = ctrl.Rule(load['высокая'] & response['нормальное'], quality['среднее'])
rule5 = ctrl.Rule(load['средняя'] & response['нормальное'], quality['среднее'])
rule6 = ctrl.Rule(load['низкая'] & response['нормальное'], quality['высокое'])
rule7 = ctrl.Rule(load['высокая'] & response['быстрое'], quality['среднее'])
rule8 = ctrl.Rule(load['средняя'] & response['быстрое'], quality['высокое'])
rule9 = ctrl.Rule(load['низкая'] & response['быстрое'], quality['высокое'])

# Правила для безопасности (3 правила)
rule_sec1 = ctrl.Rule(suspicious['высокая'], threat['высокий'])
rule_sec2 = ctrl.Rule(suspicious['средняя'], threat['средний'])
rule_sec3 = ctrl.Rule(suspicious['низкая'], threat['низкий'])

# Системы управления
quality_ctrl = ctrl.ControlSystem([rule1, rule2, rule3, rule4, rule5, rule6, rule7, rule8, rule9])
threat_ctrl = ctrl.ControlSystem([rule_sec1, rule_sec2, rule_sec3])

quality_sim = ctrl.ControlSystemSimulation(quality_ctrl)
threat_sim = ctrl.ControlSystemSimulation(threat_ctrl)

# =====================================================
# 3. Интерфейс Streamlit
# =====================================================

# Разделяем экран на две колонки
col1, col2 = st.columns([1, 1], gap="large")

with col1:
    st.subheader("Параметры сервера")
    load_input = st.slider("Нагрузка сервера (%)", 0, 100, 50)
    response_input = st.slider("Время отклика (сек)", 0.0, 10.0, 2.0)

    st.subheader("Параметры безопасности")
    suspicious_input = st.slider("Доля подозрительных запросов (%)", 0, 100, 10)
    ssl_input = st.selectbox("Наличие SSL-шифрования", ["Есть", "Нет"])

# Расчет качества через Мамдани
quality_sim.input['load'] = load_input
quality_sim.input['response'] = response_input
quality_sim.compute()
quality_result = round(quality_sim.output['quality'], 1)

# Расчет угрозы
threat_sim.input['suspicious'] = suspicious_input
threat_sim.compute()
threat_result = round(threat_sim.output['threat'], 1)

if ssl_input == "Нет":
    threat_result = min(threat_result + 30, 100.0)

with col2:
    st.subheader("Результаты оценки")

    # Красивые карточки для результатов
    st.metric(label="Качество сервиса (Мамдани)", value=f"{quality_result}%")
    if quality_result >= 80:
        st.success("Статус: Сервис работает стабильно.")
    elif quality_result >= 50:
        st.warning("Статус: Производительность снижена. Есть отклонения по нагрузке или отклику.")
    else:
        st.error("Статус: Критическое падение производительности. Требуется оптимизация сервера.")

    st.divider()  # Визуальный разделитель

    st.metric(label="Уровень угрозы", value=f"{threat_result}%")
    if threat_result >= 70:
        st.error("Статус: Высокий риск взлома. Необходимо проверить SSL и резкие скачки трафика.")
    elif threat_result >= 40:
        st.warning("Статус: Обнаружена подозрительная активность. Рекомендуется проверить журнал ошибок.")
    else:
        st.success("Статус: Угроз не обнаружено. Соединение защищено.")

# =====================================================
# 4. Итоговое заключение (На всю ширину внизу)
# =====================================================
st.markdown("---")
st.subheader("Итоговое заключение системы")

# Формируем текстовый вывод на основе текущих значений
verdict = 'безопасное и стабильное' if quality_result >= 80 and threat_result < 40 else 'требующее вмешательства администратора' if quality_result < 50 or threat_result >= 70 else 'рабочее, но с отклонениями'

st.info(f"""
**Параметры тестирования:**
- Нагрузка: **{load_input}%**, Время отклика: **{response_input} сек**
- Подозрительные запросы: **{suspicious_input}%**, SSL: **{ssl_input}**

**Вердикт:** Текущее состояние системы оценено как **{verdict}**.
""")

# =====================================================
# 5. Графики функций принадлежности
# =====================================================
st.markdown("---")
st.subheader("Функции принадлежности (Нечеткая логика)")

# График качества
with st.expander("Показать внутреннюю математику (Функции принадлежности)"):
    st.write(
        "Эти графики показывают, как программа оценивает значения. По вертикали — степень уверенности (от 0 до 1).")
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 4))

    # График качества
    ax1.plot(quality.universe, quality['низкое'].mf, 'r', label='Низкое')
    ax1.plot(quality.universe, quality['среднее'].mf, 'y', label='Среднее')
    ax1.plot(quality.universe, quality['высокое'].mf, 'g', label='Высокое')
    ax1.set_title("Качество сервиса")
    ax1.legend()

    # График угрозы
    ax2.plot(threat.universe, threat['низкий'].mf, 'g', label='Низкий')
    ax2.plot(threat.universe, threat['средний'].mf, 'y', label='Средний')
    ax2.plot(threat.universe, threat['высокий'].mf, 'r', label='Высокий')
    ax2.set_title("Уровень угрозы")
    ax2.legend()

    st.pyplot(fig)