# PhishLens — Handover Notes

This project is now yours. Everything you need for submission and viva is in
this repo; start with `README.md` (architecture, results, limitations) and
`PRODUCT.md` / `DESIGN.md` if you need the product reasoning.

## Run it locally (5 minutes)

```bash
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python scripts/train.py          # trains the model from data/ (~2 minutes)
python manage.py runserver       # http://127.0.0.1:8000/
```

Pages: `/` the checker, `/metrics` live holdout metrics,
`POST /api/check` JSON API. Tests: `python -m pytest` (83 tests).

Demo example that scores High (61/100):
`http://paypal-secure-login.com/verify/account/update?session=8839201`

## Numbers for your report (from README, printed by scripts/train.py)

- Holdout test set: 3,117 URLs (1,419 phishing / 1,698 benign)
- Accuracy 0.912 · Precision 0.935 · Recall 0.866 · F1 0.899 · ROC-AUC 0.971
- 45 URL features, 29 weighted rules, Random Forest (120 trees, depth 18)
- Headline score = 0.5 × rule score + 0.5 × model probability × 100
- Data: PhishTank (verified phishing) + Tranco top domains (benign),
  split grouped by registered domain so no domain leaks across splits

## Viva points

- It analyses the URL text only — it never visits the link, so it is safe
  by design and works before a page even loads.
- Explainability is the core idea: every verdict lists the triggered rules
  with weights, plus SHAP attributions translated into plain sentences.
- Know the limitations section of the README — examiners ask about the
  synthesised benign data and the `.online` false-positive fix.

## Deployment status — read this

The old live site (phishlens.deployxa.online) is **down** — the host dropped
the app, so do not quote that link as live in your submission unless you
redeploy first. The `Dockerfile` is portable and trains the model at build
time, so it deploys as-is on any Docker host (Render, Northflank, Fly.io,
a VPS). Two things on a new host:

1. Set a **fresh** `DJANGO_SECRET_KEY` environment variable.
2. Add your new domain to `CSRF_TRUSTED_ORIGINS` in
   `phishlens/settings.py` — it currently lists only the old
   deployxa.online origins, and the checker form will 403 without this.

Note: the model retrains on every deploy, so the `/metrics` numbers can
drift slightly between deploys. Quote the README table in your report —
those are fixed.

## History

Built Nov 9–15, 2026 and submitted to IceHacks 2026
(Devpost: https://devpost.com/software/phishlens-014pzc).
Repo transferred to khuzaifakhan008-cell on Dec 1, 2026.
