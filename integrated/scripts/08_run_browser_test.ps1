# Run from: cci-platform\integrated.  Real-browser dashboard test (MOCK AWS data). One-time: pip install playwright; playwright install chromium
python -m pytest tests\test_frontend_browser.py -v
