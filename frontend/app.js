(() => {
  "use strict";

  const state = {
    token: sessionStorage.getItem("portal_jwt") || null,
    user: null,
    records: [],
  };

  const els = {
    healthPill: document.getElementById("health-pill"),
    sessionBar: document.getElementById("session-bar"),
    sessionUserLabel: document.getElementById("session-user-label"),
    sessionRoleBadge: document.getElementById("session-role-badge"),
    logoutBtn: document.getElementById("logout-btn"),
    alertBanner: document.getElementById("alert-banner"),
    authSection: document.getElementById("auth-section"),
    portalSection: document.getElementById("portal-section"),
    tabLogin: document.getElementById("tab-login"),
    tabRegister: document.getElementById("tab-register"),
    loginForm: document.getElementById("login-form"),
    registerForm: document.getElementById("register-form"),
    loginUsername: document.getElementById("login-username"),
    loginPassword: document.getElementById("login-password"),
    summaryCards: document.getElementById("summary-cards"),
    recordsTbody: document.getElementById("records-tbody"),
    recordsScopeDesc: document.getElementById("records-scope-desc"),
    recordsActionCol: document.getElementById("records-action-col"),
    editRecordCard: document.getElementById("edit-record-card"),
    editRecordForm: document.getElementById("edit-record-form"),
    editRecordTitle: document.getElementById("edit-record-title"),
    editRecordId: document.getElementById("edit-record-id"),
    editGrade: document.getElementById("edit-grade"),
    editGpa: document.getElementById("edit-gpa"),
    editAttendance: document.getElementById("edit-attendance"),
    editStanding: document.getElementById("edit-standing"),
    editNotes: document.getElementById("edit-notes"),
    cancelEditBtn: document.getElementById("cancel-edit-btn"),
    coursesTbody: document.getElementById("courses-tbody"),
    studentsTbody: document.getElementById("students-tbody"),
    auditTbody: document.getElementById("audit-tbody"),
    auditSeverityFilter: document.getElementById("audit-severity-filter"),
    chainVerifyBanner: document.getElementById("chain-verify-banner"),
    lockoutsTbody: document.getElementById("lockouts-tbody"),
    probeOutput: document.getElementById("probe-output"),
    idorStudentId: document.getElementById("idor-student-id"),
  };

  function showAlert(message, type = "error") {
    els.alertBanner.textContent = message;
    els.alertBanner.className = `alert ${type === "success" ? "alert-success" : "alert-error"}`;
  }

  function clearAlert() {
    els.alertBanner.className = "alert hidden";
    els.alertBanner.textContent = "";
  }

  async function apiFetch(path, options = {}) {
    const headers = new Headers(options.headers || {});
    if (options.body && !headers.has("Content-Type")) {
      headers.set("Content-Type", "application/json");
    }
    if (state.token) {
      headers.set("Authorization", `Bearer ${state.token}`);
    }
    const resp = await fetch(path, { ...options, headers });
    const text = await resp.text();
    let data = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch {
      data = { detail: text };
    }
    return { ok: resp.ok, status: resp.status, data };
  }

  function createCell(text) {
    const td = document.createElement("td");
    td.textContent = text ?? "";
    return td;
  }

  function createBadge(label, variant) {
    const span = document.createElement("span");
    span.className = `badge badge-${variant}`;
    span.textContent = label;
    return span;
  }

  async function checkHealth() {
    try {
      const res = await apiFetch("/health");
      if (res.ok && res.data) {
        els.healthPill.textContent = `API Online (${res.data.env})`;
        els.healthPill.className = "pill pill-ok";
      } else {
        els.healthPill.textContent = "API Degraded";
      }
    } catch {
      els.healthPill.textContent = "API Offline";
    }
  }

  function switchAuthTab(mode) {
    clearAlert();
    const isLogin = mode === "login";
    els.tabLogin.classList.toggle("active", isLogin);
    els.tabRegister.classList.toggle("active", !isLogin);
    els.loginForm.classList.toggle("hidden", !isLogin);
    els.registerForm.classList.toggle("hidden", isLogin);
  }

  function activatePanel(panelId) {
    document.querySelectorAll("#portal-nav .nav-pill").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.panel === panelId);
    });
    document.querySelectorAll(".panel").forEach((panel) => {
      panel.classList.toggle("hidden", panel.id !== panelId);
    });
    if (panelId !== "records-panel") {
      els.editRecordCard.classList.add("hidden");
    }
  }

  function applyRoleVisibility(role) {
    document.querySelectorAll(".role-faculty, .role-admin").forEach((el) => {
      const allowFaculty = el.classList.contains("role-faculty") && role === "faculty";
      const allowAdmin = el.classList.contains("role-admin") && role === "admin";
      el.classList.toggle("hidden", !(allowFaculty || allowAdmin));
    });
  }

  function renderSummaryCards(records, courses) {
    els.summaryCards.textContent = "";
    const avgGpa =
      records.length > 0
        ? (records.reduce((acc, r) => acc + Number(r.gpa_points), 0) / records.length).toFixed(2)
        : "N/A";
    const items = [
      { label: "Authenticated Role", value: state.user.role.toUpperCase() },
      { label: "Department", value: state.user.department },
      { label: "Scoped Courses", value: String(courses.length) },
      { label: "Scoped Records (Avg GPA)", value: `${records.length} (${avgGpa})` },
    ];
    items.forEach((item) => {
      const card = document.createElement("div");
      card.className = "stat-card";
      const lbl = document.createElement("div");
      lbl.className = "stat-label";
      lbl.textContent = item.label;
      const val = document.createElement("div");
      val.className = "stat-value";
      val.textContent = item.value;
      card.append(lbl, val);
      els.summaryCards.appendChild(card);
    });
  }

  function renderRecords(records) {
    state.records = records;
    els.recordsTbody.textContent = "";
    const canEdit = state.user.role === "faculty" || state.user.role === "admin";
    els.recordsActionCol.classList.toggle("hidden", !canEdit);

    const scopeMap = {
      student: "Object-level ownership active: showing only your personal academic records.",
      faculty: "Course-scoped RBAC active: showing only students enrolled in courses you teach.",
      admin: "Administrator view: full academic records directory.",
    };
    els.recordsScopeDesc.textContent = scopeMap[state.user.role] || "";

    if (records.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = canEdit ? 9 : 8;
      td.textContent = "No academic records found for your scope.";
      tr.appendChild(td);
      els.recordsTbody.appendChild(tr);
      return;
    }

    records.forEach((rec) => {
      const tr = document.createElement("tr");
      tr.append(
        createCell(String(rec.id)),
        createCell(`${rec.student_name} (${rec.student_code || rec.student_username})`),
        createCell(`${rec.course_code} — ${rec.course_title}`),
        createCell(rec.grade),
        createCell(Number(rec.gpa_points).toFixed(2)),
        createCell(`${Number(rec.attendance_pct).toFixed(1)}%`),
        createCell(rec.academic_standing),
        createCell(rec.faculty_notes)
      );
      if (canEdit) {
        const td = document.createElement("td");
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "btn btn-secondary btn-sm";
        btn.textContent = "Update";
        btn.addEventListener("click", () => openEditRecord(rec));
        td.appendChild(btn);
        tr.appendChild(td);
      }
      els.recordsTbody.appendChild(tr);
    });
  }

  function openEditRecord(rec) {
    els.editRecordId.value = String(rec.id);
    els.editRecordTitle.textContent = `Update ${rec.student_name} — ${rec.course_code}`;
    els.editGrade.value = rec.grade;
    els.editGpa.value = String(rec.gpa_points);
    els.editAttendance.value = String(rec.attendance_pct);
    els.editStanding.value = rec.academic_standing;
    els.editNotes.value = rec.faculty_notes;
    els.editRecordCard.classList.remove("hidden");
  }

  function renderCourses(courses) {
    els.coursesTbody.textContent = "";
    courses.forEach((c) => {
      const tr = document.createElement("tr");
      tr.append(
        createCell(c.course_code),
        createCell(c.title),
        createCell(c.department),
        createCell(String(c.credits)),
        createCell(c.semester),
        createCell(c.faculty_name)
      );
      els.coursesTbody.appendChild(tr);
    });
  }

  function renderStudents(users) {
    els.studentsTbody.textContent = "";
    users.forEach((u) => {
      const tr = document.createElement("tr");
      tr.append(
        createCell(String(u.id)),
        createCell(u.username),
        createCell(u.full_name),
        createCell(u.role),
        createCell(u.department),
        createCell(u.student_code || "—")
      );
      els.studentsTbody.appendChild(tr);
    });
  }

  function renderAuditLogs(logs) {
    els.auditTbody.textContent = "";
    logs.forEach((log) => {
      const tr = document.createElement("tr");
      const sevTd = document.createElement("td");
      sevTd.appendChild(createBadge(log.severity, log.severity.toLowerCase()));
      tr.append(
        createCell(String(log.id)),
        createCell(log.event_type),
        sevTd,
        createCell(log.actor_username || "anonymous"),
        createCell(log.target_resource),
        createCell(String(log.status_code)),
        createCell(log.details),
        createCell(log.entry_hash.slice(0, 14) + "…")
      );
      els.auditTbody.appendChild(tr);
    });
  }

  function renderLockouts(lockouts) {
    els.lockoutsTbody.textContent = "";
    if (lockouts.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 5;
      td.textContent = "No active brute-force lockouts.";
      tr.appendChild(td);
      els.lockoutsTbody.appendChild(tr);
      return;
    }
    lockouts.forEach((item) => {
      const tr = document.createElement("tr");
      const actionTd = document.createElement("td");
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn btn-primary btn-sm";
      btn.textContent = "Clear Lockout";
      btn.addEventListener("click", async () => {
        const res = await apiFetch("/api/security/unlock", {
          method: "POST",
          body: JSON.stringify({ username: item.username, client_ip: item.client_ip }),
        });
        if (res.ok) {
          showAlert(`Cleared lockout for ${item.username}.`, "success");
          await loadLockouts();
          await loadAuditLogs();
        } else {
          showAlert(res.data?.detail || "Failed to unlock.");
        }
      });
      actionTd.appendChild(btn);
      tr.append(
        createCell(item.username),
        createCell(item.client_ip),
        createCell(String(item.failed_attempts)),
        createCell(`${item.remaining_seconds}s`),
        actionTd
      );
      els.lockoutsTbody.appendChild(tr);
    });
  }

  async function loadRecordsAndCourses() {
    const [recRes, courseRes] = await Promise.all([
      apiFetch("/api/records"),
      apiFetch("/api/courses"),
    ]);
    const records = recRes.ok ? recRes.data : [];
    const courses = courseRes.ok ? courseRes.data : [];
    renderRecords(records);
    renderCourses(courses);
    renderSummaryCards(records, courses);
  }

  async function loadStudents() {
    const endpoint = state.user.role === "admin" ? "/api/users" : "/api/students";
    const res = await apiFetch(endpoint);
    if (res.ok) {
      renderStudents(res.data);
    }
  }

  async function loadAuditLogs() {
    const sev = els.auditSeverityFilter.value;
    const qs = sev ? `?severity=${encodeURIComponent(sev)}` : "";
    const res = await apiFetch(`/api/audit-logs${qs}`);
    if (res.ok) {
      renderAuditLogs(res.data);
    }
  }

  async function loadLockouts() {
    const res = await apiFetch("/api/security/lockouts");
    if (res.ok) {
      renderLockouts(res.data);
    }
  }

  async function hydrateSession() {
    if (!state.token) {
      showUnauthenticated();
      return;
    }
    const me = await apiFetch("/api/auth/me");
    if (!me.ok) {
      logout(false);
      return;
    }
    state.user = me.data;
    els.authSection.classList.add("hidden");
    els.portalSection.classList.remove("hidden");
    els.sessionBar.classList.remove("hidden");
    els.sessionUserLabel.textContent = `${state.user.full_name} (@${state.user.username})`;
    els.sessionRoleBadge.textContent = state.user.role;
    els.sessionRoleBadge.className = `badge badge-${state.user.role}`;

    applyRoleVisibility(state.user.role);
    activatePanel("records-panel");
    await loadRecordsAndCourses();

    if (state.user.role === "faculty" || state.user.role === "admin") {
      await loadStudents();
    }
    if (state.user.role === "admin") {
      await Promise.all([loadAuditLogs(), loadLockouts()]);
    }
  }

  function showUnauthenticated() {
    state.user = null;
    els.authSection.classList.remove("hidden");
    els.portalSection.classList.add("hidden");
    els.sessionBar.classList.add("hidden");
    els.editRecordCard.classList.add("hidden");
  }

  function logout(notify = true) {
    state.token = null;
    sessionStorage.removeItem("portal_jwt");
    showUnauthenticated();
    if (notify) {
      showAlert("Signed out securely.", "success");
    }
  }

  // Event Listeners
  els.tabLogin.addEventListener("click", () => switchAuthTab("login"));
  els.tabRegister.addEventListener("click", () => switchAuthTab("register"));
  els.logoutBtn.addEventListener("click", () => logout(true));

  document.querySelectorAll(".persona-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      switchAuthTab("login");
      els.loginUsername.value = btn.dataset.user || "";
      els.loginPassword.value = btn.dataset.pass || "";
    });
  });

  els.loginForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    clearAlert();
    const res = await apiFetch("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({
        username: els.loginUsername.value.trim(),
        password: els.loginPassword.value,
      }),
    });
    if (!res.ok) {
      showAlert(res.data?.detail || `Authentication failed (${res.status}).`);
      return;
    }
    state.token = res.data.access_token;
    sessionStorage.setItem("portal_jwt", state.token);
    els.loginPassword.value = "";
    showAlert(`Welcome back, ${res.data.user.full_name}.`, "success");
    await hydrateSession();
  });

  els.registerForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    clearAlert();
    const payload = {
      username: document.getElementById("reg-username").value.trim(),
      email: document.getElementById("reg-email").value.trim(),
      full_name: document.getElementById("reg-fullname").value.trim(),
      department: document.getElementById("reg-department").value.trim(),
      password: document.getElementById("reg-password").value,
    };
    const res = await apiFetch("/api/auth/register", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    if (!res.ok) {
      showAlert(res.data?.detail || `Registration failed (${res.status}).`);
      return;
    }
    showAlert(
      `Account created for ${res.data.username} (${res.data.student_code}). Please sign in.`,
      "success"
    );
    els.registerForm.reset();
    switchAuthTab("login");
    els.loginUsername.value = res.data.username;
  });

  document.querySelectorAll("#portal-nav .nav-pill").forEach((btn) => {
    btn.addEventListener("click", () => activatePanel(btn.dataset.panel));
  });

  document.getElementById("refresh-records-btn").addEventListener("click", loadRecordsAndCourses);
  document.getElementById("refresh-courses-btn").addEventListener("click", loadRecordsAndCourses);
  document.getElementById("refresh-students-btn").addEventListener("click", loadStudents);
  document.getElementById("refresh-audit-btn").addEventListener("click", loadAuditLogs);
  document.getElementById("refresh-lockouts-btn").addEventListener("click", loadLockouts);
  els.auditSeverityFilter.addEventListener("change", loadAuditLogs);
  els.cancelEditBtn.addEventListener("click", () => els.editRecordCard.classList.add("hidden"));

  els.editRecordForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    clearAlert();
    const recordId = els.editRecordId.value;
    const res = await apiFetch(`/api/records/${recordId}`, {
      method: "PUT",
      body: JSON.stringify({
        grade: els.editGrade.value,
        gpa_points: Number(els.editGpa.value),
        attendance_pct: Number(els.editAttendance.value),
        academic_standing: els.editStanding.value.trim(),
        faculty_notes: els.editNotes.value.trim(),
      }),
    });
    if (!res.ok) {
      showAlert(res.data?.detail || `Update rejected (${res.status}).`);
      return;
    }
    els.editRecordCard.classList.add("hidden");
    showAlert("Academic record updated and audited.", "success");
    await loadRecordsAndCourses();
  });

  document.getElementById("verify-chain-btn").addEventListener("click", async () => {
    const res = await apiFetch("/api/audit-logs/verify");
    if (!res.ok) {
      showAlert(res.data?.detail || "Verification failed.");
      return;
    }
    els.chainVerifyBanner.textContent = res.data.message;
    els.chainVerifyBanner.className = `alert ${res.data.valid ? "alert-success" : "alert-error"}`;
  });

  document.getElementById("run-idor-probe-btn").addEventListener("click", async () => {
    const targetId = els.idorStudentId.value || "5";
    const res = await apiFetch(`/api/students/${encodeURIComponent(targetId)}/records`);
    els.probeOutput.textContent = JSON.stringify(
      { endpoint: `/api/students/${targetId}/records`, status: res.status, body: res.data },
      null,
      2
    );
  });

  document.getElementById("run-rbac-probe-btn").addEventListener("click", async () => {
    const res = await apiFetch("/api/audit-logs");
    els.probeOutput.textContent = JSON.stringify(
      { endpoint: "/api/audit-logs", status: res.status, body: res.data },
      null,
      2
    );
  });

  // Boot
  checkHealth();
  hydrateSession();
})();
