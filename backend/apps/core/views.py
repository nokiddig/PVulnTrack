import datetime
from urllib.parse import urlencode

from django.conf import settings
from django.db import connection
from django.db.models import Case, Count, IntegerField, Q, Value, When
from django.http import HttpResponse, JsonResponse
from django.shortcuts import render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.http import require_GET, require_POST, require_safe

from apps.engagements.models import running_q
from apps.findings.filters import (
    CRITICAL_HIGH,
    RUNNING_ENGAGEMENTS,
    SORTS,
    VulnerabilityFilter,
    _uuid,
    in_running_engagements_q,
    not_closed_q,
    overdue_q,
    severity_q,
    severity_rank,
)
from apps.findings.models import CLOSED_STATUSES, SEVERITY_ORDER, SLA_DAYS, VulnStatus

from . import markdown
from .http import login_required, paginate
from .permissions import visible_applications, visible_engagements, visible_vulnerabilities

SEVERITY_LABELS = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info"}


def _list_url(**filters):
    return reverse("findings:list") + (f"?{urlencode(filters)}" if filters else "")


def _severity_overview(qs, *, title, note, **filters):
    """Counts per severity. `filters` narrows the linked Vulnerabilities lists."""
    counts = dict(qs.values_list("severity").annotate(n=Count("id")))
    total = sum(counts.values())
    rows = [
        {"key": s, "label": SEVERITY_LABELS[s], "count": counts.get(s, 0),
         "share": round(100 * counts.get(s, 0) / total, 1) if total else 0,
         "url": _list_url(**filters, severity=s)}
        for s in SEVERITY_ORDER
    ]
    return {"title": title, "note": note, "rows": rows, "total": total,
            "overdue": qs.filter(overdue_q()).count(), "url": _list_url(**filters)}


@require_safe
def guide(request):
    """Quick Guide. Linked from the sign-in page, so it opens without an account; it is static help, no data."""
    signed_in = request.user.is_authenticated
    return render(request, "core/guide.html", {
        "layout": "base.html" if signed_in else "core/guide_public.html",
        "your_role": request.user.global_role if signed_in else None,
        "max_upload_mb": settings.ATTACHMENT_MAX_BYTES // (1024 * 1024),
        "sla_days": [(level, SLA_DAYS[level]) for level in SEVERITY_ORDER],
    })


def _by_severity(qs):
    """Work queues: most severe first, then the nearest due date; reports without one come last (DEC-30)."""
    return qs.order_by(severity_rank(), "due_date", "-updated_at")


def _latest(qs, limit):
    """The `limit` latest updates, shown most severe first (DEC-30).

    Picking by severity instead would fill the list with old severe reports, closed ones included.
    """
    return sorted(qs.order_by("-updated_at")[:limit], key=lambda vuln: SEVERITY_ORDER.index(vuln.severity))


@login_required
def home(request):
    user = request.user
    vulns = visible_vulnerabilities(user)
    context = {
        "open_overview": _severity_overview(
            vulns.filter(not_closed_q()), title="Lỗ hổng chưa đóng",
            note="gồm cả nháp" if user.is_internal else "đã công bố, chưa đóng", open=1,
        ),
        "applications": visible_applications(user).annotate(
            open_count=Count(
                "vulnerabilities",
                filter=Q(vulnerabilities__status__in=[VulnStatus.NEW, VulnStatus.IN_PROGRESS,
                                                      VulnStatus.IN_REVIEW]),
            )
        )[:8],
    }
    base = vulns.select_related("application", "assigned_to")
    if user.is_internal:
        engagements = visible_engagements(user)
        running = engagements.filter(running_q())
        running_count = running.count()
        context.update({
            "running_overview": _severity_overview(
                vulns.filter(in_running_engagements_q(user)),
                title="Lỗ hổng đang trong đợt kiểm thử",
                note=f"trong {running_count} đợt đang diễn ra, gồm cả nháp và đã đóng" if running_count
                else "chưa có đợt nào đang diễn ra",
                engagement=RUNNING_ENGAGEMENTS,
            ),
            "critical_high": _by_severity(base.filter(severity_q(CRITICAL_HIGH), not_closed_q()))[:6],
            "critical_high_url": _list_url(severity=CRITICAL_HIGH, open=1),
            "review_queue": _by_severity(base.filter(status=VulnStatus.IN_REVIEW))[:6],
            "overdue": _by_severity(base.filter(overdue_q()))[:6],
            "running_engagements": running.annotate(vuln_count=Count("vulnerabilities")).order_by("-start_date")[:6],
            "upcoming_engagements": engagements.filter(start_date__gt=timezone.localdate())
            .order_by("start_date")[:4],
        })
        template = "core/home_internal.html"
    else:
        context.update({
            "assigned": _by_severity(base.filter(assigned_to=user).exclude(status__in=CLOSED_STATUSES))[:8],
            "assigned_count": vulns.filter(assigned_to=user).exclude(status__in=CLOSED_STATUSES).count(),
            "recent": _latest(base, 8),
        })
        template = "core/home_developer.html"
    return render(request, template, context)


def _date(value):
    try:
        return datetime.date.fromisoformat(value) if value else None
    except ValueError:
        return None


SEARCH_KINDS = {"all": "Tất cả", "vulnerabilities": "Vulnerability", "applications": "Application",
                "engagements": "Engagement"}


def _search_applications(user, params):
    qs = visible_applications(user)
    q = (params.get("q") or "").strip()
    order = ["app_code", "id"]
    if q:
        qs = qs.filter(Q(app_code__icontains=q) | Q(name__icontains=q) | Q(owner_team__icontains=q))
        exact_first = Case(When(app_code__iexact=q, then=Value(0)), default=Value(1), output_field=IntegerField())
        order.insert(0, exact_first)
    if params.get("criticality") in ("tier1", "tier2", "tier3"):
        qs = qs.filter(criticality=params["criticality"])
    team = (params.get("team") or "").strip()
    if team:
        qs = qs.filter(owner_team__icontains=team)
    return qs.order_by(*order)


def _search_engagements(user, params):
    qs = visible_engagements(user)
    q = (params.get("q") or "").strip()
    if q:
        qs = qs.filter(Q(name__icontains=q) | Q(application__app_code__icontains=q)
                       | Q(application__name__icontains=q))
    app = _uuid(params.get("application"))
    if app:
        qs = qs.filter(application_id=app)
    date_from, date_to = _date(params.get("from")), _date(params.get("to"))
    # Intervals that overlap the chosen range; a missing end date means "still running" (search.md).
    if date_to:
        qs = qs.filter(start_date__lte=date_to)
    if date_from:
        qs = qs.filter(Q(end_date__isnull=True) | Q(end_date__gte=date_from))
    return qs.order_by("-start_date", "id")


@login_required
@require_GET
def search(request):
    user = request.user
    kind = request.GET.get("type", "all")
    if kind not in SEARCH_KINDS:
        kind = "all"
    q = (request.GET.get("q") or "").strip()
    vfilter = VulnerabilityFilter(request.GET, user, visible_vulnerabilities(user))
    context = {"kind": kind, "kinds": SEARCH_KINDS, "q": q, "vfilter": vfilter, "sorts": SORTS,
               "application_options": visible_applications(user)}
    apps_qs = _search_applications(user, request.GET)
    eng_qs = _search_engagements(user, request.GET)
    if kind == "all":
        context.update({
            "vuln_results": vfilter.queryset[:5], "vuln_count": vfilter.queryset.count(),
            "app_results": apps_qs[:5], "app_count": apps_qs.count(),
            "eng_results": eng_qs[:5], "eng_count": eng_qs.count(),
        })
    elif kind == "vulnerabilities":
        context["page"] = paginate(request, vfilter.queryset)
    elif kind == "applications":
        context["page"] = paginate(request, apps_qs)
    else:
        context["page"] = paginate(request, eng_qs)
    return render(request, "core/search.html", context)


@login_required
@require_POST
def markdown_preview(request):
    return JsonResponse({"html": markdown.render(request.POST.get("text", "")[:200_000])})


def healthz(request):
    with connection.cursor() as cursor:
        cursor.execute("SELECT 1")
    return HttpResponse("ok", content_type="text/plain")


def csrf_failure(request, reason=""):
    return render(request, "403_csrf.html", status=403)
