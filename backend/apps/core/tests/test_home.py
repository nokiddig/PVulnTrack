from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from apps.core.tests.factories import World, make_vuln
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

    def test_report_lists_come_in_order_overdue_retest_drafts(self):
        html = self.home(self.w.lead).content.decode()
        positions = [html.index(f"{title}</h2>") for title in
                     ("Quá hạn", "Chờ retest", "Nháp gần đây", "Engagement đang diễn ra")]
        self.assertEqual(positions, sorted(positions))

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

    def test_recent_lists_keep_the_latest_reports_and_show_them_by_severity(self):
        for key, user, status, limit in (("drafts", self.w.lead, VulnStatus.DRAFT, 6),
                                         ("recent", self.w.viewer, VulnStatus.NEW, 8)):
            with self.subTest(key=key):
                old = self.make("critical", updated=90, status=status)
                lows = [self.make("low", updated=i, status=status) for i in range(1, limit)]
                high = self.make("high", updated=30, status=status)
                listed = self.listed(user, key)
                self.assertEqual(listed, [high, *lows])
                self.assertNotIn(old, listed)


class DeveloperHomeTests(TestCase):
    def test_developer_home_is_unchanged(self):
        w = World()
        self.client.force_login(w.viewer)
        page = self.client.get(reverse("core:home"), **HOST)
        self.assertEqual(page.status_code, 200)
        self.assertNotContains(page, "Nháp gần đây")
        self.assertNotContains(page, "Chờ retest</h2>")
