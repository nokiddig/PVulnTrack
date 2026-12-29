from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from apps.core.tests.factories import World, make_engagement, make_vuln
from apps.findings.models import Vulnerability, VulnStatus

HOST = {"HTTP_HOST": "localhost"}
OVERDUE_SEARCH = reverse("core:search") + "?type=vulnerabilities&amp;overdue=1"


class InternalHomeLayoutTests(TestCase):
    def setUp(self):
        self.w = World()

    def home(self, user):
        self.client.force_login(user)
        return self.client.get(reverse("core:home"), **HOST)

    def test_team_queue_panel_is_gone(self):
        page = self.home(self.w.lead)
        self.assertEqual(page.status_code, 200)
        self.assertNotContains(page, "Hàng chờ của nhóm")
        self.assertNotContains(page, 'class="queue')

    def test_panels_come_in_the_agreed_order(self):
        page = self.home(self.w.lead)
        html = page.content.decode()
        positions = [html.index(f"{title}</h2>") for title in
                     ("Lỗ hổng đang trong đợt kiểm thử", "Lỗ hổng chưa đóng", "Quá hạn", "Chờ retest",
                      "Critical + High", "Engagement đang diễn ra")]
        self.assertEqual(positions, sorted(positions))
        self.assertNotContains(page, "Nháp gần đây")

    def test_overdue_panel_links_to_the_full_overdue_search(self):
        # The removed queue tile was the only way from the home page to every overdue report.
        html = self.home(self.w.lead).content.decode()
        head = html[html.index("Quá hạn</h2>"):]
        head = head[:head.index("</div>")]
        self.assertIn(OVERDUE_SEARCH, head)

    def test_admin_and_pentester_get_the_same_layout(self):
        for user in (self.w.admin, self.w.tester):
            with self.subTest(user=user.username):
                page = self.home(user)
                self.assertNotContains(page, "Hàng chờ của nhóm")
                self.assertContains(page, "Quá hạn</h2>")


class HomeSortTests(TestCase):
    """Report lists on the home page show the most severe first (DEC-30)."""

    @classmethod
    def setUpTestData(cls):
        cls.w = World()
        cls.now = timezone.now()
        Vulnerability.objects.all().delete()

    def make(self, severity, *, updated=1, due=None, **extra):
        """`updated` is days ago; `due` is days from now."""
        due_date = self.now + timezone.timedelta(days=due) if due is not None else None
        return make_vuln(self.w.engagement, self.w.tester, severity=severity, due_date=due_date,
                         updated_at=self.now - timezone.timedelta(days=updated), **extra)

    def listed(self, user, key):
        self.client.force_login(user)
        return list(self.client.get(reverse("core:home"), **HOST).context[key])

    def test_overdue_and_retest_by_severity_then_due_date(self):
        for key, status, offset in (("overdue", VulnStatus.NEW, -20), ("review_queue", VulnStatus.IN_REVIEW, 5)):
            with self.subTest(key=key):
                low = self.make("low", due=offset, status=status)
                later = self.make("critical", due=offset + 3, status=status)
                sooner = self.make("critical", due=offset + 2, status=status)
                self.assertEqual(self.listed(self.w.lead, key), [sooner, later, low])

    def test_reports_without_due_date_come_last_within_their_severity(self):
        undated = self.make("high", status=VulnStatus.IN_REVIEW)
        dated = self.make("high", due=9, status=VulnStatus.IN_REVIEW)
        medium = self.make("medium", due=1, status=VulnStatus.IN_REVIEW)
        self.assertEqual(self.listed(self.w.lead, "review_queue"), [dated, undated, medium])

    def test_most_severe_overdue_reports_are_kept_when_the_list_is_cut(self):
        for _ in range(6):
            self.make("low", due=-30)
        critical = self.make("critical", due=-1)
        self.assertEqual(self.listed(self.w.lead, "overdue")[0], critical)

    def test_assigned_reports_by_severity(self):
        low = self.make("low", due=1, assignee=self.w.maint)
        high = self.make("high", due=9, assignee=self.w.maint)
        self.assertEqual(self.listed(self.w.maint, "assigned"), [high, low])

    def test_recent_list_keeps_the_latest_reports_and_shows_them_by_severity(self):
        old = self.make("critical", updated=90)
        lows = [self.make("low", updated=i) for i in range(1, 8)]
        high = self.make("high", updated=30)
        listed = self.listed(self.w.viewer, "recent")
        self.assertEqual(listed, [high, *lows])
        self.assertNotIn(old, listed)

    def test_critical_high_by_severity_then_due_date(self):
        high = self.make("high", due=1)
        undated = self.make("critical")
        dated = self.make("critical", due=9)
        self.assertEqual(self.listed(self.w.lead, "critical_high"), [dated, undated, high])


class InternalHomePanelTests(TestCase):
    """What the two overviews and the Critical + High panel count (DEC-30)."""

    @classmethod
    def setUpTestData(cls):
        cls.w = w = World()
        Vulnerability.objects.all().delete()
        tester = w.tester
        past = timezone.now() - timezone.timedelta(days=2)
        open_ended = make_engagement(w.app, start=0, end=None)
        last_day = make_engagement(w.app, start=-9, end=0)
        cls.running = [
            make_vuln(w.engagement, tester, severity="critical", due_date=past),
            make_vuln(w.engagement, tester, severity="low", status=VulnStatus.DRAFT),
            make_vuln(open_ended, tester, severity="high", status=VulnStatus.DRAFT),
            make_vuln(last_day, tester, severity="high", status=VulnStatus.FIXED),
        ]
        cls.not_running = [
            make_vuln(make_engagement(w.app, start=-9, end=-1), tester, severity="critical", due_date=past),
            make_vuln(make_engagement(w.app, start=1, end=9), tester, severity="medium"),
            make_vuln(make_engagement(w.app, status="archived"), tester, severity="high",
                      status=VulnStatus.WONT_FIX),
        ]
        cls.other_app = make_vuln(w.other_engagement, w.admin, severity="critical")

    def home(self, user):
        self.client.force_login(user)
        return self.client.get(reverse("core:home"), **HOST)

    def listed_at(self, url):
        page = self.client.get(url, **HOST)
        self.assertEqual(page.status_code, 200)
        return set(page.context["page"].paginator.object_list)

    def test_running_overview_counts_every_report_of_running_engagements(self):
        overview = self.home(self.w.lead).context["running_overview"]
        self.assertEqual({row["key"]: row["count"] for row in overview["rows"]},
                         {"critical": 1, "high": 2, "medium": 0, "low": 1, "info": 0})
        self.assertEqual(overview["total"], 4)
        self.assertEqual(overview["overdue"], 1)  # the overdue report of the finished engagement is not counted
        self.assertIn("3 đợt đang diễn ra", overview["note"])

    def test_open_overview_counts_everything_but_fixed_and_wont_fix(self):
        overview = self.home(self.w.lead).context["open_overview"]
        self.assertEqual({row["key"]: row["count"] for row in overview["rows"]},
                         {"critical": 2, "high": 1, "medium": 1, "low": 1, "info": 0})
        self.assertEqual(overview["total"], 5)
        self.assertEqual(overview["overdue"], 2)

    def test_scope_is_applied_before_counting(self):
        for user, running, not_closed, severe in ((self.w.admin, 5, 6, 4), (self.w.tester, 4, 5, 3),
                                                  (self.w.lead_out, 0, 0, 0)):
            with self.subTest(user=user.username):
                context = self.home(user).context
                self.assertEqual(context["running_overview"]["total"], running)
                self.assertEqual(context["open_overview"]["total"], not_closed)
                self.assertEqual(len(context["critical_high"]), severe)

    def test_overview_links_open_exactly_the_counted_reports(self):
        page = self.home(self.w.lead)
        not_closed = {v for v in self.running + self.not_running if not v.is_closed}
        for key, counted in (("running_overview", set(self.running)), ("open_overview", not_closed)):
            overview = page.context[key]
            self.assertEqual(self.listed_at(overview["url"]), counted)
            for row in overview["rows"]:
                with self.subTest(overview=key, severity=row["key"]):
                    self.assertContains(page, row["url"].replace("&", "&amp;"))
                    self.assertEqual(self.listed_at(row["url"]), {v for v in counted if v.severity == row["key"]})

    def test_critical_high_holds_unclosed_reports_drafts_included(self):
        page = self.home(self.w.lead)
        expected = {self.running[0], self.running[2], self.not_running[0]}
        self.assertEqual(set(page.context["critical_high"]), expected)
        url = page.context["critical_high_url"]
        self.assertContains(page, url.replace("&", "&amp;"))
        self.assertEqual(self.listed_at(url), expected)

    def test_no_running_engagement(self):
        page = self.home(self.w.lead_out)
        self.assertEqual(page.context["running_overview"]["note"], "chưa có đợt nào đang diễn ra")
        self.assertContains(page, "Không có báo cáo Critical hoặc High chưa đóng")


class DeveloperHomeTests(TestCase):
    """The two top panels of the developer home page (DEC-30)."""

    @classmethod
    def setUpTestData(cls):
        cls.w = w = World()  # w.draft and w.new sit in a running engagement; w.new is assigned to w.maint
        finished = make_engagement(w.app, start=-9, end=-1)
        past = timezone.now() - timezone.timedelta(days=2)
        cls.fixed = make_vuln(w.engagement, w.tester, severity="low", status=VulnStatus.FIXED, assignee=w.maint)
        cls.earlier = make_vuln(finished, w.tester, severity="critical", assignee=w.maint, due_date=past)

    def home(self, user):
        self.client.force_login(user)
        page = self.client.get(reverse("core:home"), **HOST)
        self.assertEqual(page.status_code, 200)
        return page

    def listed_at(self, url):
        page = self.client.get(url, **HOST)
        self.assertEqual(page.status_code, 200)
        return set(page.context["page"].paginator.object_list)

    def test_panels(self):
        page = self.home(self.w.viewer)
        html = page.content.decode()
        positions = [html.index(f"{title}</h2>") for title in
                     ("Lỗ hổng được giao và chưa đóng", "Lỗ hổng đang trong đợt kiểm thử", "Application của tôi",
                      "Cập nhật gần đây")]
        self.assertEqual(positions, sorted(positions))
        for title in ("Lỗ hổng chưa đóng", "Được giao cho tôi", "Critical + High", "Chờ retest"):
            self.assertNotContains(page, f"{title}</h2>")

    def test_running_overview_counts_published_reports_only(self):
        overview = self.home(self.w.viewer).context["running_overview"]
        self.assertEqual({row["key"]: row["count"] for row in overview["rows"]},
                         {"critical": 0, "high": 1, "medium": 0, "low": 1, "info": 0})
        self.assertEqual(overview["total"], 2)  # neither the draft nor the report of the finished engagement
        self.assertEqual(overview["overdue"], 0)
        self.assertEqual(overview["note"], "trong 1 đợt đang diễn ra, gồm cả đã đóng")

    def test_running_overview_links_open_exactly_the_counted_reports(self):
        page = self.home(self.w.viewer)
        overview = page.context["running_overview"]
        counted = {self.w.new, self.fixed}
        self.assertEqual(self.listed_at(overview["url"]), counted)
        for row in overview["rows"]:
            with self.subTest(severity=row["key"]):
                self.assertContains(page, row["url"].replace("&", "&amp;"))
                self.assertEqual(self.listed_at(row["url"]), {v for v in counted if v.severity == row["key"]})

    def test_assigned_panel_and_its_link_hold_the_same_unclosed_reports(self):
        page = self.home(self.w.maint)
        expected = {self.w.new, self.earlier}
        self.assertEqual(set(page.context["assigned"]), expected)
        self.assertEqual(page.context["assigned_count"], 2)
        url = reverse("core:search") + "?type=vulnerabilities&assignee=me&open=1"
        self.assertContains(page, url.replace("&", "&amp;"))
        self.assertEqual(self.listed_at(url), expected)

    def test_developer_without_membership_sees_no_panels(self):
        page = self.home(self.w.dev_out)
        self.assertEqual(page.context["running_overview"]["total"], 0)
        self.assertNotContains(page, "Lỗ hổng đang trong đợt kiểm thử</h2>")
        self.assertContains(page, "Bạn chưa được cấp quyền trên application nào")
