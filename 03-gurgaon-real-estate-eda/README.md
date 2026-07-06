# 🏢 Gurgaon Real Estate Market Analysis (EDA)

An end-to-end Exploratory Data Analysis addressing 10 core business questions for a real estate advisory firm operating in Gurgaon, India[cite: 3]. This analysis tracks how regulatory trust (RERA), structural readiness, sizing, and brand value impact pricing metrics[cite: 3].

## 📊 Core Business Answers Summary
Based on our exploratory pipelines on `data.csv`, here are the data-driven insights:

1. **Premium Premiums (RERA):** RERA-approved properties command a distinct price premium over non-approved ones, showcasing regulatory trust value[cite: 3, 4].
2. **Readiness Impact:** Ready-to-move properties cost significantly more on average compared to under-construction variants[cite: 3, 4].
3. **Economies of Scale:** Larger homes are **not always** more expensive per square foot, revealing clear scaling discounts in real estate sizing trends[cite: 3, 4].
4. **Builder Authority:** Reputation heavily drives valuation; the top 5 builders consistently maintain a significantly higher rate per square foot[cite: 3, 4].

---

## 📈 Visualizing the Data

### 1. Property Area vs. Total Valuation
We mapped out how property size directly impacts price scaling using a Seaborn scatterplot[cite: 4].

![Price vs Area Trend](visualizations/price_vs_area.png)

### 2. Sizing vs. Rate Per Square Foot
To test if larger homes carry an increased rate premium, we analyzed the relationship between `area` and `rate_per_sqft`[cite: 4].

![Rate per Sqft Scaling](visualizations/rate_vs_area.png)

---

## 🛠️ Step-by-Step Data Pipeline Implemented
1. **Sanitization:** Standardized messy column headers by stripping trailing spaces and converting text formats to unified snake_case configurations[cite: 4].
2. **Type Enforcement:** Stripped commas out of raw text listings and cast columns to native numerical types (`float`/`int`) to prepare fields for mathematical aggregations[cite: 4].
3. **Deduplication:** Dropped duplicate listings across identical societies to prevent artificial skewing of locality medians[cite: 4].
4. **Statistical Querying:** Leveraged Pandas `groupby()` functions combined with custom conditional masking to extract KPIs matching investor criteria[cite: 3, 4].