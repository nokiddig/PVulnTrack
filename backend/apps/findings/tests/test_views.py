"""Four cases per endpoint (AGENTS.md step 4): anonymous, out of scope (404), visible but read-only (403), allowed."""

import io
import re
from pathlib import Path

from django.contrib.staticfiles import finders
from django.test import SimpleTestCase, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone
from openpyxl import load_workbook

from apps.attachments.models import Attachment
from apps.core.tests.factories import World, add_member, make_app, make_comment, make_engagement, make_vuln
from apps.engagements.models import Engagement
from apps.findings import exports, services
from apps.findings.forms import VulnCreateForm, VulnEditForm
from apps.findings.models import Tag, Vulnerability, VulnStatus, VulnStatusLog

HOST = {"HTTP_HOST": "localhost"}


class ViewTestCase(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.w = World()

    def as_user(self, user):
        self.client.force_login(user)

    def get(self, url, **extra):
        return self.client.get(url, **HOST, **extra)

    def post(self, url, data=None, **extra):
        return self.client.post(url, data or {}, **HOST, **extra)


class DetailViewTests(ViewTestCase):
    def url(self, vuln):
        return reverse("findings:detail", args=[vuln.pk])

    def test_anonymous_redirects_to_login(self):
        response = self.get(self.url(self.w.new))
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response["Location"].startswith("/login/"))

    def test_out_of_scope_is_404(self):
        self.as_user(self.w.dev_out)
        self.assertEqual(self.get(self.url(self.w.new)).status_code, 404)
        self.as_user(self.w.lead_out)
        self.assertEqual(self.get(self.url(self.w.new)).status_code, 404)

    def test_developer_gets_404_for_draft(self):
        self.as_user(self.w.maint)
        self.assertEqual(self.get(self.url(self.w.draft)).status_code, 404)

    def test_developer_page_hides_internal_comments_and_draft_logs(self):
        make_comment(self.w.new, self.w.tester, "Ghi chú nội bộ bí mật", internal=True)
        make_comment(self.w.new, self.w.tester, "Ghi chú công khai")
        self.as_user(self.w.viewer)
        response = self.get(self.url(self.w.new))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Ghi chú công khai")
        self.assertNotContains(response, "Ghi chú nội bộ bí mật")
        logs = response.context["logs"]
        self.assertFalse(any(log.new_status == VulnStatus.DRAFT for log in logs))
        self.assertIsNone(response.context["status_form"])  # viewer cannot change status
        self.assertIsNone(response.context["assign_form"])

    def test_internal_member_sees_everything(self):
        make_comment(self.w.new, self.w.tester, "Ghi chú nội bộ bí mật", internal=True)
        self.as_user(self.w.lead)
        response = self.get(self.url(self.w.new))
        self.assertContains(response, "Ghi chú nội bộ bí mật")
        self.assertIsNotNone(response.context["assign_form"])


class DetailLayoutTests(ViewTestCase):
    """Header without creation/update stamps; status history sits above the status form (DEC-29)."""

    def url(self, vuln):
        return reverse("findings:detail", args=[vuln.pk])

    def test_header_meta_drops_created_and_updated(self):
        self.as_user(self.w.lead)
        html = self.get(self.url(self.w.new)).content.decode()
        meta = re.search(r'<div class="vhead__meta">(.*?)</div>', html, re.S).group(1)
        self.assertIn("Người xử lý", meta)
        self.assertNotIn("Cập nhật", meta)
        self.assertNotIn("bởi", meta)
        self.assertNotIn(self.w.tester.full_name, meta)  # the reporter still shows under "Liên hệ"
        self.assertIn(self.w.tester.full_name, html)

    def meta_and_aside(self, user):
        self.as_user(user)
        html = self.get(self.url(self.w.new)).content.decode()
        meta = re.search(r'<div class="vhead__meta">(.*?)</div>', html, re.S).group(1)
        aside = re.search(r'<aside class="stack">(.*?)</aside>', html, re.S).group(1)
        return meta, aside

    def test_header_meta_shows_due_date_without_time(self):
        due = services.due_date_from(timezone.localdate() + timezone.timedelta(days=10))
        Vulnerability.objects.filter(pk=self.w.new.pk).update(due_date=due)
        meta, _ = self.meta_and_aside(self.w.lead)
        self.assertIn(f"Hạn: {timezone.localtime(due):%d/%m/%Y}", meta)
        self.assertNotIn("23:59", meta)

    def test_header_meta_holds_engagement_and_tags(self):
        self.w.new.tags.add(Tag.objects.create(name="Xác thực", color_hex="#2b45c4"))
        meta, aside = self.meta_and_aside(self.w.lead)
        self.assertIn(reverse("engagements:detail", args=[self.w.engagement.pk]), meta)
        self.assertIn(self.w.engagement.name, meta)
        self.assertIn("Xác thực", meta)
        self.assertNotIn(self.w.engagement.name, aside)
        self.assertNotIn("Tags</h2>", aside)

    def test_developer_meta_shows_tags_but_not_engagement_panel_info(self):
        # Unchanged visibility: the side panel that held the engagement link was internal-only.
        self.w.new.tags.add(Tag.objects.create(name="Thanh toán", color_hex="#17734a"))
        meta, _ = self.meta_and_aside(self.w.viewer)
        self.assertIn("Thanh toán", meta)
        self.assertNotIn("Engagement:", meta)

    def test_untagged_report_says_so(self):
        meta, _ = self.meta_and_aside(self.w.lead)
        self.assertIn("Tags: chưa gắn", " ".join(meta.split()))

    def test_history_is_in_the_side_column_above_the_status_form(self):
        self.as_user(self.w.tester)
        html = self.get(self.url(self.w.new)).content.decode()
        aside = html.index('<aside class="stack">')  # the page's side column, not the navigation sidebar
        history, status = html.index('id="history"'), html.index('id="status"')
        self.assertLess(aside, history)
        self.assertLess(history, status)

    def test_long_history_collapses_older_entries(self):
        for i in range(6):
            VulnStatusLog.objects.create(vulnerability=self.w.new, changed_by=self.w.tester,
                                         old_status=VulnStatus.NEW, new_status=VulnStatus.IN_PROGRESS,
                                         note=f"Lượt {i}")
        self.as_user(self.w.lead)
        response = self.get(self.url(self.w.new))
        self.assertEqual(len(response.context["recent_logs"]), 5)
        self.assertEqual(len(response.context["older_logs"]), 3)  # draft, publish, first loop entry
        self.assertContains(response, "Xem 3 thay đổi trước")
        self.assertContains(response, "Lượt 5")

    def test_template_comments_do_not_leak_into_the_page(self):
        # Django's {# #} is single-line only; a multi-line one renders as text under every form field.
        self.as_user(self.w.lead)
        self.assertNotContains(self.get(self.url(self.w.new)), "{#")

    def test_short_history_is_not_collapsed(self):
        self.as_user(self.w.lead)
        response = self.get(self.url(self.w.new))
        self.assertEqual(response.context["older_logs"], [])
        self.assertNotContains(response, "thay đổi trước")


class StatusViewTests(ViewTestCase):
    def url(self):
        return reverse("findings:status", args=[self.w.new.pk])

    def data(self, status, **extra):
        return {"status": status, "revision": self.w.new.revision, **extra}

    def test_anonymous_fetch_gets_401(self):
        response = self.post(self.url(), self.data("in_progress"), HTTP_X_REQUESTED_WITH="fetch")
        self.assertEqual(response.status_code, 401)

    def test_out_of_scope_is_404(self):
        self.as_user(self.w.tester_out)
        self.assertEqual(self.post(self.url(), self.data("in_progress")).status_code, 404)

    def test_viewer_is_403(self):
        self.as_user(self.w.viewer)
        self.assertEqual(self.post(self.url(), self.data("in_progress")).status_code, 403)

    def test_assigned_maintainer_moves_forward(self):
        self.as_user(self.w.maint)
        response = self.post(self.url(), self.data("in_progress"))
        self.assertEqual(response.status_code, 302)
        self.w.new.refresh_from_db()
        self.assertEqual(self.w.new.status, VulnStatus.IN_PROGRESS)

    def test_stale_revision_returns_409(self):
        self.as_user(self.w.tester)
        response = self.post(self.url(), {"status": "in_progress", "revision": self.w.new.revision - 1})
        self.assertEqual(response.status_code, 409)

    def test_closing_without_note_returns_422_and_keeps_choice(self):
        self.as_user(self.w.tester)
        response = self.post(self.url(), self.data("wont_fix", note="   "))
        self.assertEqual(response.status_code, 422)
        form = response.context["status_form"]
        self.assertTrue(form.has_error("note"))
        self.assertEqual(form["status"].value(), "wont_fix")
        self.w.new.refresh_from_db()
        self.assertEqual(self.w.new.status, VulnStatus.NEW)

    def test_closing_note_becomes_final_comment(self):
        self.as_user(self.w.tester)
        response = self.post(self.url(), self.data("fixed", note="Retest đạt, đã vá ở bản 2.3"))
        self.assertEqual(response.status_code, 302)
        self.w.new.refresh_from_db()
        self.assertEqual(self.w.new.status, VulnStatus.FIXED)
        self.assertEqual(self.w.new.final_comment, "Retest đạt, đã vá ở bản 2.3")
        self.assertEqual(self.w.new.status_logs.last().note, "Retest đạt, đã vá ở bản 2.3")

    def test_status_form_has_no_separate_final_comment_field(self):
        self.as_user(self.w.tester)
        response = self.get(reverse("findings:detail", args=[self.w.new.pk]))
        self.assertNotIn("final_comment", response.context["status_form"].fields)
        self.assertNotContains(response, 'name="final_comment"')


class AssignViewTests(ViewTestCase):
    def url(self):
        return reverse("findings:assign", args=[self.w.new.pk])

    def data(self, user):
        return {"assignee": str(user.pk), "due_date": "", "revision": self.w.new.revision}

    def test_anonymous_redirects(self):
        self.assertEqual(self.post(self.url(), self.data(self.w.maint)).status_code, 302)

    def test_out_of_scope_is_404(self):
        self.as_user(self.w.dev_out)
        self.assertEqual(self.post(self.url(), self.data(self.w.maint)).status_code, 404)

    def test_developer_is_403(self):
        self.as_user(self.w.maint)
        self.assertEqual(self.post(self.url(), self.data(self.w.maint)).status_code, 403)

    def test_lead_assigns(self):
        self.as_user(self.w.lead)
        self.assertEqual(self.post(self.url(), self.data(self.w.viewer)).status_code, 302)
        self.w.new.refresh_from_db()
        self.assertEqual(self.w.new.assigned_to, self.w.viewer)

    def test_outsider_developer_is_not_a_valid_choice(self):
        self.as_user(self.w.lead)
        self.assertEqual(self.post(self.url(), self.data(self.w.dev_out)).status_code, 422)


class CreateAndEditViewTests(ViewTestCase):
    def test_create_requires_login(self):
        self.assertEqual(self.get(reverse("findings:create")).status_code, 302)

    def test_create_from_out_of_scope_engagement_is_404(self):
        self.as_user(self.w.tester)
        url = reverse("engagements:vuln_create", args=[self.w.other_engagement.pk])
        self.assertEqual(self.get(url).status_code, 404)

    def test_developer_cannot_create(self):
        self.as_user(self.w.maint)
        self.assertEqual(self.get(reverse("findings:create")).status_code, 403)
        url = reverse("engagements:vuln_create", args=[self.w.engagement.pk])
        self.assertEqual(self.get(url).status_code, 403)

    def test_dialog_create_returns_201_with_location(self):
        self.as_user(self.w.tester)
        url = reverse("engagements:vuln_create", args=[self.w.engagement.pk])
        response = self.post(url, {"engagement": self.w.engagement.pk, "title": "IDOR", "severity": "high",
                                   "description": "Mô tả"}, HTTP_X_VULNTRACK_DIALOG="1")
        self.assertEqual(response.status_code, 201)
        self.assertIn("/vulnerabilities/", response.json()["location"])

    def test_dialog_validation_error_returns_422_html(self):
        self.as_user(self.w.tester)
        response = self.post(reverse("findings:create"), {"title": ""}, HTTP_X_VULNTRACK_DIALOG="1")
        self.assertEqual(response.status_code, 422)
        self.assertIn("html", response.json())

    DETAILS = {
        "cvss_score": "8.1", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
        "affected_assets": "GET /invoices/{id}\n\n  https://pay.example.com  ",
        "technical_details": "Thiếu kiểm tra sở hữu", "poc": "Đổi `invoice_id`",
        "impact": "Lộ hóa đơn", "recommendation": "Lọc theo merchant",
    }

    def create_data(self, **extra):
        return {"engagement": self.w.engagement.pk, "title": "IDOR", "severity": "high", "description": "Mô tả",
                **extra}

    def test_create_and_edit_forms_have_the_same_report_fields(self):
        # DEC-38: only the hidden revision (optimistic lock) is specific to editing.
        create = list(VulnCreateForm(engagements=Engagement.objects.none()).fields)
        edit = list(VulnEditForm(engagements=Engagement.objects.none()).fields)
        self.assertEqual(create, [name for name in edit if name != "revision"])

    def test_every_report_field_is_rendered_when_creating_and_editing(self):
        Tag.objects.create(name="API")  # tags render as checkboxes, so one has to exist
        self.as_user(self.w.tester)
        fixed = reverse("engagements:vuln_create", args=[self.w.engagement.pk])
        pages = {
            "page": self.get(reverse("findings:create")).content.decode(),
            "dialog": self.get(reverse("findings:create"), HTTP_X_VULNTRACK_DIALOG="1").json()["html"],
            "engagement dialog": self.get(fixed, HTTP_X_VULNTRACK_DIALOG="1").json()["html"],
            "edit": self.get(reverse("findings:edit", args=[self.w.new.pk])).content.decode(),
        }
        fields = [f for f in VulnEditForm(engagements=Engagement.objects.none()).fields if f != "revision"]
        for where, html in pages.items():
            for name in fields:
                with self.subTest(where=where, field=name):
                    self.assertIn(f'name="{name}"', html)

    def test_create_saves_every_report_field(self):
        self.as_user(self.w.tester)
        response = self.post(reverse("findings:create"), self.create_data(**self.DETAILS),
                             HTTP_X_VULNTRACK_DIALOG="1")
        self.assertEqual(response.status_code, 201)
        vuln = Vulnerability.objects.get(vuln_code=response.json()["code"])
        self.assertEqual(vuln.status, VulnStatus.DRAFT)
        self.assertEqual(str(vuln.cvss_score), "8.1")
        self.assertEqual(vuln.affected_assets, ["GET /invoices/{id}", "https://pay.example.com"])
        for field in ("cvss_vector", "technical_details", "poc", "impact", "recommendation"):
            self.assertEqual(getattr(vuln, field), self.DETAILS[field], field)

    def test_create_with_invalid_details_keeps_input_and_saves_nothing(self):
        self.as_user(self.w.tester)
        before = Vulnerability.objects.count()
        data = self.create_data(**{**self.DETAILS, "cvss_score": "11", "cvss_vector": "AV:N"})
        response = self.post(reverse("findings:create"), data, HTTP_X_VULNTRACK_DIALOG="1")
        self.assertEqual(response.status_code, 422)
        html = response.json()["html"]
        self.assertIn("Vector CVSS không đúng định dạng", html)
        self.assertIn(self.DETAILS["impact"], html)
        self.assertIn(self.DETAILS["recommendation"], html)
        self.assertEqual(Vulnerability.objects.count(), before)

    def test_create_with_details_checks_the_same_permissions(self):
        url = reverse("engagements:vuln_create", args=[self.w.engagement.pk])
        before = Vulnerability.objects.count()
        for user, status in ((None, 302), (self.w.tester_out, 404), (self.w.maint, 403)):
            with self.subTest(status=status):
                if user:
                    self.as_user(user)
                self.assertEqual(self.post(url, self.create_data(**self.DETAILS)).status_code, status)
        self.assertEqual(Vulnerability.objects.count(), before)

    def test_image_upload_is_offered_only_when_editing_an_open_report(self):
        closed = make_vuln(self.w.engagement, self.w.tester, status=VulnStatus.FIXED)
        self.as_user(self.w.lead)  # a lead may still edit a closed report but not add files to it
        for url, offered in ((reverse("findings:edit", args=[self.w.new.pk]), True),
                             (reverse("findings:edit", args=[closed.pk]), False),
                             (reverse("findings:create"), False)):
            with self.subTest(url=url):
                html = self.get(url).content.decode()
                self.assertEqual(html.count("data-upload-url="), 5 if offered else 0)  # five Markdown fields

    def test_edit_four_cases(self):
        url = reverse("findings:edit", args=[self.w.new.pk])
        self.assertEqual(self.get(url).status_code, 302)
        self.as_user(self.w.dev_out)
        self.assertEqual(self.get(url).status_code, 404)
        self.as_user(self.w.maint)
        self.assertEqual(self.get(url).status_code, 403)
        self.as_user(self.w.tester)
        self.assertEqual(self.get(url).status_code, 200)

    def test_edit_with_stale_revision_is_409(self):
        self.as_user(self.w.tester)
        url = reverse("findings:edit", args=[self.w.new.pk])
        response = self.post(url, {"revision": self.w.new.revision - 1, "title": "Mới",
                                   "engagement": self.w.engagement.pk, "severity": "low", "description": "x"})
        self.assertEqual(response.status_code, 409)


class ListAndSearchTests(ViewTestCase):
    def test_developer_list_and_search_exclude_drafts(self):
        self.as_user(self.w.maint)
        response = self.get(reverse("findings:list"))
        codes = [v.vuln_code for v in response.context["page"].object_list]
        self.assertIn(self.w.new.vuln_code, codes)
        self.assertNotIn(self.w.draft.vuln_code, codes)
        response = self.get(reverse("core:search"), data={"type": "vulnerabilities", "q": self.w.draft.vuln_code})
        self.assertEqual(response.context["page"].paginator.count, 0)

    def test_developer_cannot_filter_by_draft_status(self):
        self.as_user(self.w.maint)
        response = self.get(reverse("findings:list"), data={"status": "draft"})
        self.assertEqual(response.context["vfilter"].status, "")

    def test_counts_respect_scope(self):
        self.as_user(self.w.tester)
        response = self.get(reverse("findings:list"))
        self.assertEqual(response.context["page"].paginator.count, 2)  # draft + new on PAY, not CRM


class GroupedFilterTests(ViewTestCase):
    """Filter choices that stand for several values; the home page links to them (DEC-14, DEC-30)."""

    @classmethod
    def setUpTestData(cls):
        super().setUpTestData()
        w = cls.w
        Vulnerability.objects.all().delete()
        cls.finished = make_engagement(w.app, start=-20, end=-10)
        cls.draft = make_vuln(w.engagement, w.tester, severity="critical", status=VulnStatus.DRAFT)
        cls.high = make_vuln(w.engagement, w.tester, severity="high")
        cls.closed = make_vuln(w.engagement, w.tester, severity="high", status=VulnStatus.FIXED)
        cls.low = make_vuln(cls.finished, w.tester, severity="low", status=VulnStatus.IN_REVIEW)
        cls.outside = make_vuln(w.other_engagement, w.admin, severity="critical")

    def listed(self, **params):
        response = self.get(reverse("findings:list"), data=params)
        self.assertEqual(response.status_code, 200)
        return set(response.context["page"].object_list)

    def test_internal_member(self):
        self.as_user(self.w.lead)
        self.assertEqual(self.listed(engagement="running"), {self.draft, self.high, self.closed})
        self.assertEqual(self.listed(severity="critical_high"), {self.draft, self.high, self.closed})
        self.assertEqual(self.listed(open="1"), {self.draft, self.high, self.low})
        self.assertEqual(self.listed(open="1", status="fixed"), set())
        self.assertEqual(self.listed(engagement="running", severity="critical_high", open="1"),
                         {self.draft, self.high})

    def test_developer_never_sees_drafts(self):
        self.as_user(self.w.viewer)
        self.assertEqual(self.listed(open="1"), {self.high, self.low})
        self.assertEqual(self.listed(severity="critical_high"), {self.high, self.closed})
        self.assertEqual(self.listed(engagement="running"), {self.high, self.closed})

    def options(self, url, **params):
        """Engagement ids offered by the filter bar, without "Tất cả" and "Đang diễn ra"."""
        html = self.get(url, data=params).content.decode()
        select = re.search(r'<select id="f-eng".*?</select>', html, re.S).group(0)
        return set(re.findall(r'value="([^"]+)"', select)) - {"running"}

    def test_every_role_picks_from_the_engagements_in_scope(self):
        w = self.w
        make_engagement(w.app, status="archived")
        in_scope = {str(w.engagement.pk), str(self.finished.pk)}
        for user, expected in ((w.viewer, in_scope), (w.lead, in_scope), (w.dev_out, set()),
                               (w.admin, in_scope | {str(w.other_engagement.pk)})):
            for url, params in ((reverse("findings:list"), {}),
                                (reverse("core:search"), {"type": "vulnerabilities"})):
                with self.subTest(user=user.username, url=url):
                    self.as_user(user)
                    self.assertEqual(self.options(url, **params), expected)

    def test_developer_filters_by_one_engagement(self):
        self.as_user(self.w.viewer)
        self.assertEqual(self.listed(engagement=self.w.engagement.pk), {self.high, self.closed})  # not the draft
        self.assertEqual(self.listed(engagement=self.finished.pk), {self.low})
        self.assertEqual(self.listed(engagement=self.w.engagement.pk, open="1"), {self.high})
        page = self.get(reverse("findings:list"), data={"engagement": self.finished.pk})
        self.assertContains(page, f'<option value="{self.finished.pk}" selected>PAY · {self.finished.name}</option>',
                            html=True)

    def test_engagement_out_of_scope_or_archived_matches_nothing(self):
        archived = make_engagement(self.w.app, status="archived")
        make_vuln(archived, self.w.tester, severity="low")
        for user in (self.w.viewer, self.w.lead):
            self.as_user(user)
            for engagement in (self.w.other_engagement, archived):
                with self.subTest(user=user.username, engagement=engagement.name):
                    self.assertEqual(self.listed(engagement=engagement.pk), set())

    def test_application_page_offers_only_its_own_engagements(self):
        second = make_app("MOB")
        add_member(second, self.w.viewer, "dev_viewer")
        elsewhere = make_engagement(second)
        self.as_user(self.w.viewer)
        self.assertEqual(self.options(reverse("applications:detail", args=[self.w.app.pk])),
                         {str(self.w.engagement.pk), str(self.finished.pk)})
        self.assertIn(str(elsewhere.pk), self.options(reverse("findings:list")))
        self.assertEqual(self.options(reverse("findings:list"), application=second.pk), {str(elsewhere.pk)})

    def test_running_choice_stays_in_scope(self):
        self.as_user(self.w.dev_out)
        self.assertEqual(self.listed(engagement="running"), set())

    def test_choices_are_offered_and_stay_selected(self):
        self.as_user(self.w.lead)
        page = self.get(reverse("findings:list"),
                        data={"engagement": "running", "severity": "critical_high", "open": "1"})
        for value, label in (("running", "Đang diễn ra"), ("critical_high", "Critical + High")):
            self.assertContains(page, f'<option value="{value}" selected>{label}</option>', html=True)
        self.assertContains(page, '<input type="checkbox" name="open" value="1" data-autosubmit checked>', html=True)
        self.assertContains(
            page, 'action="/vulnerabilities/export/?engagement=running&amp;severity=critical_high&amp;open=1'
                  '&amp;sort=severity"')

    def test_not_closed_is_an_unticked_box_for_every_role(self):
        for user in (self.w.lead, self.w.viewer):
            with self.subTest(user=user.username):
                self.as_user(user)
                page = self.get(reverse("findings:list"))
                self.assertContains(page, "Chưa đóng</label>")
                self.assertContains(page, '<input type="checkbox" name="open" value="1" data-autosubmit>', html=True)


class DefaultSortTests(ViewTestCase):
    """Every Vulnerability list opens most severe first, then latest update first (DEC-14)."""

    @classmethod
    def setUpTestData(cls):
        super().setUpTestData()
        w, now = cls.w, timezone.now()
        Vulnerability.objects.all().delete()
        # Updated in the opposite order of severity, so sorting by update time would fail these tests.
        severities = ("critical", "high", "medium", "low", "info")
        cls.by_severity = [
            make_vuln(w.engagement, w.tester, severity=s, updated_at=now - timezone.timedelta(days=10 - i)).vuln_code
            for i, s in enumerate(severities)
        ]
        newer_high = make_vuln(w.engagement, w.tester, severity="high", updated_at=now)
        cls.by_severity.insert(1, newer_high.vuln_code)

    def codes(self, url, key="page", **params):
        response = self.get(url, data=params)
        self.assertEqual(response.status_code, 200)
        return [v.vuln_code for v in response.context[key]]

    def test_every_list_defaults_to_severity(self):
        self.as_user(self.w.admin)
        search = reverse("core:search")
        for url, params in ((reverse("findings:list"), {}), (search, {"type": "vulnerabilities"}),
                            (reverse("engagements:detail", args=[self.w.engagement.pk]), {}),
                            (reverse("applications:detail", args=[self.w.app.pk]), {}),
                            (reverse("vtadmin:vulnerabilities"), {})):
            with self.subTest(url=url):
                self.assertEqual(self.codes(url, **params), self.by_severity)
        self.assertEqual(self.codes(search, key="vuln_results"), self.by_severity[:5])

    def test_developer_list_defaults_to_severity(self):
        self.as_user(self.w.viewer)
        self.assertEqual(self.codes(reverse("findings:list")), self.by_severity)

    def test_unknown_sort_falls_back_to_severity(self):
        self.as_user(self.w.lead)
        self.assertEqual(self.codes(reverse("findings:list"), sort="x"), self.by_severity)

    def test_update_time_can_still_be_chosen(self):
        self.as_user(self.w.lead)
        latest_first = [v.vuln_code for v in Vulnerability.objects.order_by("-updated_at")]
        self.assertNotEqual(latest_first, self.by_severity)
        self.assertEqual(self.codes(reverse("findings:list"), sort="updated"), latest_first)

    def test_severity_is_preselected_in_the_sort_box(self):
        self.as_user(self.w.lead)
        self.assertContains(self.get(reverse("findings:list")), '<option value="severity" selected>')


class ExportTests(ViewTestCase):
    def url(self):
        return reverse("engagements:export", args=[self.w.engagement.pk])

    def test_four_cases(self):
        self.assertEqual(self.post(self.url()).status_code, 302)
        self.as_user(self.w.lead_out)
        self.assertEqual(self.post(self.url()).status_code, 404)
        self.as_user(self.w.maint)
        self.assertEqual(self.post(self.url()).status_code, 403)
        self.as_user(self.w.tester)
        response = self.post(self.url())
        self.assertEqual(response.status_code, 200)
        self.assertIn("attachment;", response["Content-Disposition"])


# Column positions in the exported sheet (STT, ID, TÊN LỖ HỔNG, MÔ TẢ, MỨC ĐỘ ẢNH HƯỞNG,
# TÀI NGUYÊN BỊ ẢNH HƯỞNG, MINH CHỨNG, MỨC ĐỘ NGHIÊM TRỌNG, YÊU CẦU XỬ LÝ).
NO, CODE, TITLE, DESCRIPTION, IMPACT, ASSETS, POC, SEVERITY, RECOMMENDATION = range(9)


class ExportLayoutTests(ViewTestCase):
    """Report layout: Times New Roman 12, upper-case pink header, bordered table, plain text, severity colours."""

    @classmethod
    def setUpTestData(cls):
        super().setUpTestData()
        w = cls.w
        cls.fixed_low = make_vuln(w.engagement, w.tester, status=VulnStatus.FIXED, severity="low")
        cls.critical = make_vuln(
            w.engagement, w.tester, status=VulnStatus.IN_PROGRESS, severity="critical",
            title="SQL injection ở bộ lọc giao dịch",
            description="Tham số `q` không được **lọc**.",
            technical_details="Truy vấn ghép chuỗi:\n\n```sql\nSELECT 1\n```",
            impact="Lộ *toàn bộ* dữ liệu giao dịch.",
            affected_assets=["https://pay.example.com/search", "10.0.0.5"],
            poc="1. Mở trang tìm kiếm\n2. Nhập `' OR 1=1--`",
            recommendation="Dùng **truy vấn tham số hóa**.",
        )
        cls.info = make_vuln(w.engagement, w.tester, status=VulnStatus.NEW, severity="info")
        cls.wont_fix_medium = make_vuln(w.engagement, w.tester, status=VulnStatus.WONT_FIX, severity="medium")

    def sheet(self):
        self.as_user(self.w.lead)
        response = self.post(reverse("engagements:export", args=[self.w.engagement.pk]))
        self.assertEqual(response.status_code, 200)
        return load_workbook(io.BytesIO(response.content)).active

    def row_of(self, vuln):
        return next(r for r in self.sheet().iter_rows(min_row=2) if r[CODE].value == vuln.vuln_code)

    def test_header_is_upper_case_on_light_pink(self):
        header = next(self.sheet().iter_rows(max_row=1))
        self.assertEqual([c.value for c in header], [
            "STT", "ID", "TÊN LỖ HỔNG", "MÔ TẢ", "MỨC ĐỘ ẢNH HƯỞNG", "TÀI NGUYÊN BỊ ẢNH HƯỞNG",
            "MINH CHỨNG", "MỨC ĐỘ NGHIÊM TRỌNG", "YÊU CẦU XỬ LÝ",
        ])
        for cell in header:
            self.assertEqual(cell.value, cell.value.upper())
            self.assertEqual(cell.fill.fgColor.rgb, "FF" + exports.HEADER_FILL)
            self.assertTrue(cell.font.bold)

    def test_every_table_cell_is_times_new_roman_12_with_borders(self):
        rows = list(self.sheet().iter_rows())
        self.assertEqual(len(rows), 6)  # header + 5 published reports
        for row in rows:
            self.assertEqual(len(row), 9)
            for cell in row:
                self.assertEqual((cell.font.name, cell.font.sz), ("Times New Roman", 12), cell.coordinate)
                for side in (cell.border.left, cell.border.right, cell.border.top, cell.border.bottom):
                    self.assertEqual(side.style, "thin", cell.coordinate)

    def test_drafts_and_other_engagements_excluded_sorted_by_severity(self):
        rows = list(self.sheet().iter_rows(min_row=2, values_only=True))
        self.assertEqual([r[CODE] for r in rows], [
            self.critical.vuln_code, self.w.new.vuln_code, self.wont_fix_medium.vuln_code,
            self.fixed_low.vuln_code, self.info.vuln_code,
        ])
        self.assertEqual([r[NO] for r in rows], [1, 2, 3, 4, 5])
        self.assertNotIn(self.w.draft.vuln_code, [r[CODE] for r in rows])

    def test_content_columns_are_plain_text(self):
        values = [c.value for c in self.row_of(self.critical)]
        self.assertEqual(values[TITLE], "SQL injection ở bộ lọc giao dịch")
        self.assertEqual(values[DESCRIPTION],
                         "Tham số q không được lọc.\n\nChi tiết kỹ thuật:\nTruy vấn ghép chuỗi:\n\nSELECT 1")
        self.assertEqual(values[IMPACT], "Lộ toàn bộ dữ liệu giao dịch.")
        self.assertEqual(values[ASSETS], "https://pay.example.com/search\n10.0.0.5")
        self.assertEqual(values[POC], "1. Mở trang tìm kiếm\n2. Nhập ' OR 1=1--")
        self.assertEqual(values[SEVERITY], "Critical")
        self.assertEqual(values[RECOMMENDATION], "Dùng truy vấn tham số hóa.")

    def test_severity_cells_are_coloured_per_level(self):
        fills = {r[CODE].value: r[SEVERITY].fill.fgColor.rgb for r in self.sheet().iter_rows(min_row=2)}
        expected = {
            self.critical.vuln_code: "critical", self.w.new.vuln_code: "high",
            self.wont_fix_medium.vuln_code: "medium", self.fixed_low.vuln_code: "low", self.info.vuln_code: "info",
        }
        for code, severity in expected.items():
            self.assertEqual(fills[code], "FF" + exports.SEVERITY_STYLES[severity][0], severity)
        self.assertEqual(len(set(fills.values())), 5)

    def test_rows_grow_with_their_content(self):
        sheet = self.sheet()
        height = {r[CODE].value: sheet.row_dimensions[r[CODE].row].height for r in sheet.iter_rows(min_row=2)}
        self.assertEqual(height[self.fixed_low.vuln_code], exports.LINE_HEIGHT)  # every cell fits on one line
        # The description is the tallest cell: 6 lines (text, blank, label, text, blank, code).
        self.assertEqual(height[self.critical.vuln_code], 6 * exports.LINE_HEIGHT)
        self.assertGreater(sheet.row_dimensions[1].height, exports.LINE_HEIGHT)  # MỨC ĐỘ NGHIÊM TRỌNG wraps

    def test_long_text_raises_the_row_up_to_the_excel_limit(self):
        self.critical.poc = "Gửi request tới máy chủ thanh toán. " * 40
        self.critical.save(update_fields=["poc"])
        row = self.row_of(self.critical)
        height = row[0].parent.row_dimensions[row[0].row].height
        self.assertGreater(height, 6 * exports.LINE_HEIGHT)
        self.critical.poc = "dòng\n" * 500
        self.critical.save(update_fields=["poc"])
        row = self.row_of(self.critical)
        self.assertEqual(row[0].parent.row_dimensions[row[0].row].height, exports.MAX_ROW_HEIGHT)

    def test_formulas_are_written_as_text(self):
        self.w.new.title = "=HYPERLINK(\"http://evil\",\"x\")"
        self.w.new.recommendation = "=1+1"
        self.w.new.save(update_fields=["title", "recommendation"])
        row = self.row_of(self.w.new)
        for cell in (row[TITLE], row[RECOMMENDATION]):
            self.assertEqual(cell.data_type, "s")
            self.assertTrue(cell.value.startswith("="))


    def test_control_characters_do_not_break_the_export(self):
        self.critical.poc = "```\n\x1b[31mERROR\x1b[0m\x07 stack\n```"
        self.critical.save(update_fields=["poc"])
        self.assertEqual(self.row_of(self.critical)[POC].value, "[31mERROR[0m stack")

    def test_text_longer_than_an_excel_cell_is_cut(self):
        self.critical.poc = "A" * 40_000
        self.critical.save(update_fields=["poc"])
        cell = self.row_of(self.critical)[POC]
        self.assertLessEqual(len(cell.value), 32_767)
        self.assertTrue(cell.value.endswith(exports.TRUNCATED))


def attach(vuln, name, *, section="poc", inline=False, deleted=False):
    # Metadata only: the export never opens the stored file.
    return Attachment.objects.create(
        vulnerability=vuln, uploaded_by=vuln.created_by, file_name=name, file=f"test/{name}",
        mime_type="image/png", size=10, sha256="0" * 64, section=section, is_inline=inline,
        deleted_at=timezone.now() if deleted else None,
    )


@override_settings(SITE_URL="https://vulntrack.example")
class ExportEvidenceLinkTests(ViewTestCase):
    """The MINH CHỨNG column links every file of the report's evidence section."""

    @classmethod
    def setUpTestData(cls):
        super().setUpTestData()
        w = cls.w
        cls.vuln = make_vuln(w.engagement, w.tester, poc="Gửi `' OR 1=1--` vào ô tìm kiếm.")
        cls.poc_file = attach(cls.vuln, "poc-login.png")
        cls.retest_file = attach(cls.vuln, "retest.pdf", section="retest_evidence")
        cls.general_file = attach(cls.vuln, "burp.zip", section="general")
        attach(cls.vuln, "da-go.png", deleted=True)
        attach(cls.vuln, "anh-trong-noi-dung.png", inline=True)

    def cell(self, vuln):
        self.as_user(self.w.lead)
        response = self.post(reverse("engagements:export", args=[self.w.engagement.pk]))
        sheet = load_workbook(io.BytesIO(response.content)).active
        return next(r for r in sheet.iter_rows(min_row=2) if r[CODE].value == vuln.vuln_code)[POC].value

    def link(self, attachment):
        return f"https://vulntrack.example/attachments/{attachment.pk}/content"

    def test_poc_text_then_one_link_per_evidence_file(self):
        self.assertEqual(self.cell(self.vuln), "\n".join([
            "Gửi ' OR 1=1-- vào ô tìm kiếm.",
            "",
            "Tệp minh chứng:",
            f"• poc-login.png (PoC): {self.link(self.poc_file)}",
            f"• retest.pdf (Bằng chứng retest): {self.link(self.retest_file)}",
            f"• burp.zip (Tệp chung): {self.link(self.general_file)}",
        ]))

    def test_removed_files_and_inline_images_are_not_listed(self):
        value = self.cell(self.vuln)
        self.assertNotIn("da-go.png", value)
        self.assertNotIn("anh-trong-noi-dung.png", value)

    def test_report_without_files_keeps_only_its_poc(self):
        plain = make_vuln(self.w.engagement, self.w.tester, poc="Chỉ có **mô tả** PoC.")
        self.assertEqual(self.cell(plain), "Chỉ có mô tả PoC.")

    def test_files_without_poc_text(self):
        bare = make_vuln(self.w.engagement, self.w.tester, poc="")
        only = attach(bare, "only.png")
        self.assertEqual(self.cell(bare), f"Tệp minh chứng:\n• only.png (PoC): {self.link(only)}")

    def test_a_poc_too_long_for_the_cell_is_cut_but_links_are_kept(self):
        Vulnerability.objects.filter(pk=self.vuln.pk).update(poc="x" * 40_000)
        value = self.cell(self.vuln)
        self.assertLessEqual(len(value), exports.CELL_LIMIT)
        self.assertIn(exports.TRUNCATED, value)
        self.assertTrue(value.endswith(self.link(self.general_file)))

    def test_file_names_are_text_not_formulas(self):
        bare = make_vuln(self.w.engagement, self.w.tester, poc="")
        attach(bare, "=HYPERLINK(1).png")
        self.as_user(self.w.lead)
        response = self.post(reverse("engagements:export", args=[self.w.engagement.pk]))
        sheet = load_workbook(io.BytesIO(response.content)).active
        cell = next(r for r in sheet.iter_rows(min_row=2) if r[CODE].value == bare.vuln_code)[POC]
        self.assertEqual(cell.data_type, "s")


class ExportLineCountTests(SimpleTestCase):
    def test_line_breaks_and_wrapping(self):
        self.assertEqual(exports.line_count("", 60), 1)
        self.assertEqual(exports.line_count("a\nb\n\nc", 10), 4)
        short, long = exports.line_count("từ " * 10, 60), exports.line_count("từ " * 100, 60)
        self.assertEqual(short, 1)
        self.assertGreaterEqual(long, 4)  # ~4 real lines of Times New Roman; the estimate must not be lower

    def test_words_longer_than_the_column_break_anywhere(self):
        url = "https://pay.example.com/" + "a" * 300
        self.assertGreater(exports.line_count(url, 32), 8)

    def test_upper_case_and_bold_need_more_room(self):
        text = "nghiêm trọng " * 6
        self.assertGreater(exports.line_count(text.upper(), 30), exports.line_count(text, 30))
        self.assertGreaterEqual(exports.line_count(text.upper(), 30, bold=True), exports.line_count(text.upper(), 30))


class SeverityColourTests(SimpleTestCase):
    """The Excel export repeats the light theme's severity colours; this keeps the two from drifting apart."""

    def light_theme_tokens(self):
        css = Path(finders.find("vulntrack/css/tokens.css")).read_text(encoding="utf-8")
        block = re.search(r':root, \[data-theme="light"\] \{(.*?)\n\}', css, re.S).group(1)
        return {m[1]: m[2].upper() for m in re.finditer(r"--sev-([a-z]+(?:-ink)?):\s*#([0-9a-fA-F]{6})", block)}

    def test_excel_severity_cells_use_the_light_theme_colours(self):
        tokens = self.light_theme_tokens()
        for level in ("critical", "high", "medium", "low"):
            self.assertEqual(exports.SEVERITY_STYLES[level], (tokens[level], tokens[f"{level}-ink"]), level)
