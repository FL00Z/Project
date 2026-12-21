# Data Analyst Capstone: Job Market & Technology Trends

Capstone project for the IBM Data Analyst Professional Certificate. It collects data from an API and a web page, runs exploratory analysis on survey data, and presents the findings as a dashboard and slide deck about programming language and database trends.

## Key findings (from the presentation)

- **Job postings:** C leads with 13,498 postings, far ahead of Java (2,609).
- **Salary:** Swift has the highest average annual salary ($130,801).
- **Languages in use:** JavaScript is the most used language today (37,492 respondents).
- **Databases:** PostgreSQL ranks first for current use (25,536 respondents).

## Repository structure

```
.
├── notebooks/
│   ├── 01_Collecting_Jobs_Data_Using_API.ipynb   # Jobs API calls -> job-postings.xlsx
│   ├── 02_Jobs_API_Flask_Server.ipynb            # Flask server the API lab talks to
│   ├── 03_Web_Scraping.ipynb                     # Scrapes language salaries -> popular-languages.csv
│   └── 04_Exploratory_Data_Analysis.ipynb        # EDA on survey data
├── data/
│   ├── job-postings.xlsx        # Job counts by location and technology
│   ├── popular-languages.csv    # Average annual salary by language (scraped)
│   ├── top10-tables.csv         # Top 10 survey results by category
│   └── dashboard-data.csv       # Combined data used for the dashboard
└── presentation/
    ├── Data_Analyst_Capstone_Presentation.pptx
    ├── Data_Analyst_Capstone_Template_2026.pptx
    └── chart-data/              # Excel sources for the charts on slides 7-11
```

## Workflow

1. **Collect** job posting counts through an API (notebooks 01 and 02).
2. **Scrape** average salaries by programming language (notebook 03).
3. **Explore** survey data: missing values, job satisfaction, remote work, language trends by region (notebook 04).
4. **Visualize** the results in a dashboard built from `data/dashboard-data.csv`.
5. **Present** the findings in the slide deck.

## Getting started

```bash
git clone https://github.com/<your-username>/data-analyst-capstone.git
cd data-analyst-capstone
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
jupyter notebook
```

Some notebooks load datasets or call endpoints hosted by IBM Skills Network, so they need an internet connection and may stop working if those resources are moved.

## Acknowledgements

The notebooks are based on IBM Skills Network lab material (© IBM Corporation). Check the license notes inside each notebook before reusing them.

## Notes

- Slides 14 to 16 of the presentation summarize the three dashboard tabs. Add your dashboard screenshots to those slides.
- Replace `[Your Name]` on the title slide before presenting.
