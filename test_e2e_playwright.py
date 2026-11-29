import re
import time
from playwright.sync_api import Page, expect

BASE_URL = "http://127.0.0.1:5000"


def test_uc1_to_uc6_end_to_end_flows(page: Page):
    unique_user = f"pw_{int(time.time())}"
    unique_email = f"{unique_user}@example.com"
    strong_pass = "V@ultGuard2026!"

    # UC-1: User Registration (Normal Flow)
    page.goto(f"{BASE_URL}/register")
    page.locator("input[name='username']").fill(unique_user)
    page.locator("input[name='email']").fill(unique_email)
    page.locator("input[name='password']").fill(strong_pass)
    page.locator("form:has(input[name='email']) button, form:has(input[name='email']) input[type='submit']").click()
    expect(page).to_have_url(re.compile(r".*/login"))

    # UC-1: Duplicate Registration Rejection (Alternate / Exceptional Flow)
    page.goto(f"{BASE_URL}/register")
    page.locator("input[name='username']").fill(unique_user)
    page.locator("input[name='email']").fill(unique_email)
    page.locator("input[name='password']").fill(strong_pass)
    page.locator("form:has(input[name='email']) button, form:has(input[name='email']) input[type='submit']").click()
    expect(page).not_to_have_url(re.compile(r".*/dashboard"))

    # UC-2: Valid User Authentication (Normal Flow)
    page.goto(f"{BASE_URL}/login")
    page.locator("input[name='username']").fill(unique_user)
    page.locator("input[name='password']").fill(strong_pass)
    page.locator("form:has(input[name='password']) button, form:has(input[name='password']) input[type='submit']").click()
    expect(page).to_have_url(re.compile(r".*/dashboard"))

    # UC-3: Add Encrypted Vault Entry (Normal Flow)
    page.locator("input[name='title']").fill("GitHub Production")
    page.locator("input[name='secret_data']").fill("S3cr3t!Pass99")
    page.locator("form:has(input[name='secret_data']) button, form:has(input[name='secret_data']) input[type='submit']").click()
    expect(page.locator("body")).to_contain_text("GitHub Production")

    # UC-4: Search Vault Entries (Normal & Alternate Flow)
    page.locator("input[name='q']").fill("GitHub")
    page.locator("form:has(input[name='q']) button, form:has(input[name='q']) input[type='submit']").click()
    expect(page.locator("body")).to_contain_text("GitHub Production")

    page.locator("input[name='q']").fill("NoSuchService999")
    page.locator("form:has(input[name='q']) button, form:has(input[name='q']) input[type='submit']").click()
    expect(page.locator("body")).not_to_contain_text("GitHub Production")

    page.goto(f"{BASE_URL}/dashboard")
    expect(page.locator("body")).to_contain_text("GitHub Production")

    # UC-3: Stored XSS Prevention (Exceptional Flow)
    xss_payload = "<script>alert('XSS')</script>"
    dialog_triggered = False

    def handle_dialog(dialog):
        nonlocal dialog_triggered
        dialog_triggered = True
        dialog.dismiss()

    page.on("dialog", handle_dialog)
    page.locator("input[name='title']").fill(xss_payload)
    page.locator("input[name='secret_data']").fill("Payload123!")
    page.locator("form:has(input[name='secret_data']) button, form:has(input[name='secret_data']) input[type='submit']").click()

    expect(page.locator("body")).to_contain_text(xss_payload)
    assert not dialog_triggered

    # UC-5: Delete Vault Entry (Normal Flow)
    delete_btn = page.locator("form[action*='delete'] button, form[action*='delete'] input[type='submit']").first
    if delete_btn.count() > 0:
        delete_btn.click()
        expect(page.locator("body")).not_to_contain_text("GitHub Production")

    # UC-6: Logout & Session Termination (Normal & Exceptional Flow)
    logout_btn = page.locator("form[action*='logout'] button, form[action*='logout'] input[type='submit'], a[href*='logout']").first
    if logout_btn.count() > 0:
        logout_btn.click()
    else:
        page.goto(f"{BASE_URL}/logout")

    page.goto(f"{BASE_URL}/dashboard")
    expect(page).to_have_url(re.compile(r".*/login"))

    # UC-2: SQL Injection Prevention at Login (Exceptional Flow)
    page.locator("input[name='username']").fill("' OR '1'='1' --")
    page.locator("input[name='password']").fill("anything1234")
    page.locator("form:has(input[name='password']) button, form:has(input[name='password']) input[type='submit']").click()
    expect(page).not_to_have_url(re.compile(r".*/dashboard"))
