from pathlib import Path


def test_crypt_console_exposes_all_four_products_and_no_legacy_market_name():
    html = (Path(__file__).resolve().parents[1] / "console" / "index.html").read_text(encoding="utf-8")
    for name in ("Llink", "Think", "ManageInk", "ClassInk", "PrimeInk", "Suivi", "ClassInk Manager"):
        assert name in html
    assert "Soko" not in html
    assert "SOKO" not in html
    assert "page-soko" not in html
    assert "loadSoko" not in html


def test_crypt_console_overview_and_manageink_commerce_views_are_present():
    html = (Path(__file__).resolve().parents[1] / "console" / "index.html").read_text(encoding="utf-8")
    assert 'id="productOverviewCards"' in html
    assert "Promise.allSettled" in html
    assert "commercial_by_currency" in html
    assert "open_debt_amount" in html
    assert "inventory_purchase_value" in html
    assert "inventory_sale_value" in html
    assert "devices_online" in html



def test_crypt_console_renders_llink_wallet_balances_usage_and_purchase_metrics():
    html = (Path(__file__).resolve().parents[1] / "console" / "index.html").read_text(encoding="utf-8")
    for token in (
        "m.credit_totals||{}",
        "wallet.online_balance",
        "wallet.offline_balance",
        "wallet.daily_free_balance",
        "wallet.credit_debt",
        "m.usage_transactions_scanned",
        "m.usage_credits_scanned",
        "m.purchase_grants_scanned",
        "m.purchased_credits_scanned",
        "app.management_message",
        "wallets_truncated",
    ):
        assert token in html
