import { useState, useEffect, useRef, useCallback } from "react";
import { Analytics } from "@vercel/analytics/react";

// ─── AUTH ENGINE ──────────────────────────────────────────────────────────────
// Simple but solid: SHA-256 hashing, rate-limiting, session tokens, audit log

const sha256 = async (str) => {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(str));
  return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2,"0")).join("");
};

const AUTH_STORE_KEY   = "noon_auth_cfg";
const SESSION_KEY      = "noon_session";
const AUDIT_KEY        = "noon_audit";
const MAX_ATTEMPTS     = 5;
const LOCKOUT_MS       = 15 * 60 * 1000; // 15 min
const SESSION_TTL_MS   = 8  * 60 * 60 * 1000; // 8 hr

// Persist auth config (hashed passwords) in localStorage
const loadAuthCfg = () => {
  try { return JSON.parse(localStorage.getItem(AUTH_STORE_KEY) || "null"); } catch { return null; }
};
const saveAuthCfg = (cfg) => localStorage.setItem(AUTH_STORE_KEY, JSON.stringify(cfg));

// Session helpers
const createSession = (payload) => {
  const token = crypto.randomUUID();
  const session = { token, payload, expiresAt: Date.now() + SESSION_TTL_MS };
  sessionStorage.setItem(SESSION_KEY, JSON.stringify(session));
  return session;
};
const loadSession = () => {
  try {
    const s = JSON.parse(sessionStorage.getItem(SESSION_KEY) || "null");
    if (!s || Date.now() > s.expiresAt) { sessionStorage.removeItem(SESSION_KEY); return null; }
    return s;
  } catch { return null; }
};
const clearSession = () => sessionStorage.removeItem(SESSION_KEY);

// Brute-force protection — stored in sessionStorage per device
const getAttempts = (username) => {
  try {
    const all = JSON.parse(sessionStorage.getItem("noon_attempts") || "{}");
    return all[username] || { count: 0, since: Date.now() };
  } catch { return { count: 0, since: Date.now() }; }
};
const recordAttempt = (username) => {
  try {
    const all = JSON.parse(sessionStorage.getItem("noon_attempts") || "{}");
    const prev = all[username] || { count: 0, since: Date.now() };
    const isNew = Date.now() - prev.since > LOCKOUT_MS;
    all[username] = isNew ? { count: 1, since: Date.now() } : { ...prev, count: prev.count + 1 };
    sessionStorage.setItem("noon_attempts", JSON.stringify(all));
    return all[username];
  } catch { return { count: 1, since: Date.now() }; }
};
const clearAttempts = (username) => {
  try {
    const all = JSON.parse(sessionStorage.getItem("noon_attempts") || "{}");
    delete all[username];
    sessionStorage.setItem("noon_attempts", JSON.stringify(all));
  } catch {}
};

// Audit log — last 50 events
const addAuditEvent = (type, username, detail = "") => {
  try {
    const log = JSON.parse(localStorage.getItem(AUDIT_KEY) || "[]");
    log.unshift({ type, username, detail, ts: new Date().toISOString() });
    localStorage.setItem(AUDIT_KEY, JSON.stringify(log.slice(0, 50)));
  } catch {}
};
const loadAuditLog = () => {
  try { return JSON.parse(localStorage.getItem(AUDIT_KEY) || "[]"); } catch { return []; }
};

// Default admin hash — first time setup: admin / NoonAdmin2024!
const DEFAULT_ADMIN_HASH = ""; // filled on first run

// Main auth function — returns { ok, user, error, lockoutMinutes }
const attemptLogin = async (username, password, data) => {
  const atk = getAttempts(username);
  // Lockout check
  if (atk.count >= MAX_ATTEMPTS) {
    const remain = Math.ceil((LOCKOUT_MS - (Date.now() - atk.since)) / 60000);
    if (remain > 0) return { ok: false, error: `الحساب مقفل مؤقتاً. حاول بعد ${remain} دقيقة.`, lockout: true };
  }

  const hash = await sha256(password.trim());
  const cfg = loadAuthCfg();

  // ── Check admin ──
  if (username.trim().toLowerCase() === (cfg?.adminUsername || "admin")) {
    const validHash = cfg?.adminHash || await sha256("NoonAdmin2024!");
    if (hash === validHash) {
      clearAttempts(username);
      addAuditEvent("login_success", username, "admin");
      return { ok: true, user: { role: "admin", name: cfg?.adminName || "الإدارة", username } };
    }
  }

  // ── Check student / parent accounts ──
  for (const acc of (data.accounts || [])) {
    if (username.trim() === acc.studentUsername && hash === acc.studentPasswordHash) {
      const st = data.students.find(s => s.id === acc.studentId);
      if (!st) continue;
      clearAttempts(username);
      addAuditEvent("login_success", username, "student");
      return { ok: true, user: { role: "student", name: st.name, studentId: st.id, group: st.group } };
    }
    if (username.trim() === acc.parentUsername && hash === acc.parentPasswordHash) {
      const st = data.students.find(s => s.id === acc.studentId);
      if (!st) continue;
      clearAttempts(username);
      addAuditEvent("login_success", username, "parent");
      return { ok: true, user: { role: "parent", name: `${st.parentName} (ولي أمر ${st.name})`, studentId: st.id, childName: st.name } };
    }
  }

  // Failed
  const upd = recordAttempt(username);
  addAuditEvent("login_fail", username, `attempt ${upd.count}/${MAX_ATTEMPTS}`);
  const left = MAX_ATTEMPTS - upd.count;
  if (left <= 0) return { ok: false, error: `تم قفل الحساب لمدة 15 دقيقة بسبب المحاولات المتكررة.`, lockout: true };
  if (left <= 2) return { ok: false, error: `اسم المستخدم أو كلمة المرور غير صحيحة. تبقّى لك ${left} محاولة.` };
  return { ok: false, error: "اسم المستخدم أو كلمة المرور غير صحيحة." };
};

// Hash a plain password — used when saving account credentials
const hashPassword = (pwd) => sha256(pwd.trim());

// ─── INITIAL DATA ─────────────────────────────────────────────────────────────
const INITIAL_DATA = {
  students: [
    { id: 1, name: "علي محمد الجابري",   group: "IDP", parentName: "محمد الجابري",  phone: "07801234567", avatar: "ع", fees: 150000, paid: 100000 },
    { id: 2, name: "زينب كريم العبيدي",  group: "NEP", parentName: "كريم العبيدي",  phone: "07709876543", avatar: "ز", fees: 150000, paid: 150000 },
    { id: 3, name: "حسين علي الموسوي",   group: "IDP", parentName: "علي الموسوي",   phone: "07811122334", avatar: "ح", fees: 150000, paid: 50000  },
    { id: 4, name: "سارة أحمد الزيدي",   group: "NAP", parentName: "أحمد الزيدي",   phone: "07712233445", avatar: "س", fees: 150000, paid: 150000 },
  ],
  subjects: [
    { id: 1, name: "الرياضيات",    color: "#FF5A5F" },
    { id: 2, name: "الفيزياء",     color: "#7C6FEB" },
    { id: 3, name: "الكيمياء",     color: "#FF8C42" },
    { id: 4, name: "الأحياء",      color: "#2DD4BF" },
    { id: 5, name: "اللغة العربية", color: "#E879A0" },
  ],
  exams: [
    { id: 1, name: "شهري أول",  subjectId: 1, maxScore: 100, date: "2024-03-10" },
    { id: 2, name: "يومي أول",  subjectId: 1, maxScore: 20,  date: "2024-03-05" },
    { id: 3, name: "شهري أول",  subjectId: 2, maxScore: 100, date: "2024-03-12" },
    { id: 4, name: "يومي ثاني", subjectId: 2, maxScore: 20,  date: "2024-03-08" },
    { id: 5, name: "شهري أول",  subjectId: 3, maxScore: 100, date: "2024-03-14" },
  ],
  grades: [
    { studentId: 1, examId: 1, score: 87 },
    { studentId: 1, examId: 2, score: 18 },
    { studentId: 1, examId: 3, score: 92 },
    { studentId: 1, examId: 4, score: 17 },
    { studentId: 1, examId: 5, score: 78 },
    { studentId: 2, examId: 1, score: 95 },
    { studentId: 2, examId: 2, score: 20 },
    { studentId: 3, examId: 1, score: 60 },
    { studentId: 3, examId: 3, score: 55 },
  ],
  schedule: [
    { id: 1, day: "الأحد",     subject: "الرياضيات",    time: "09:00 - 10:30", teacher: "م. سعد علي",    room: "قاعة A", group: "IDP" },
    { id: 2, day: "الأحد",     subject: "الفيزياء",     time: "11:00 - 12:30", teacher: "م. لمياء حسن",  room: "قاعة B", group: "IDP" },
    { id: 3, day: "الاثنين",   subject: "الكيمياء",     time: "09:00 - 10:30", teacher: "م. ياسر محمود", room: "قاعة C", group: "IDP" },
    { id: 4, day: "الاثنين",   subject: "الأحياء",      time: "11:00 - 12:30", teacher: "م. رنا عباس",   room: "قاعة A", group: "IDP" },
    { id: 5, day: "الثلاثاء",  subject: "الرياضيات",    time: "09:00 - 10:30", teacher: "م. سعد علي",    room: "قاعة A", group: "NEP" },
    { id: 6, day: "الأربعاء",  subject: "اللغة العربية", time: "10:00 - 11:30", teacher: "م. نور الدين", room: "قاعة D", group: "IDP" },
  ],
  videos: [
    { id: 1, title: "شرح الاشتقاق - الرياضيات", teacher: "م. سعد علي",    subjectId: 1, duration: "45:22", thumbnail: null, url: "#", views: 128 },
    { id: 2, title: "قوانين نيوتن - الفيزياء",   teacher: "م. لمياء حسن",  subjectId: 2, duration: "38:10", thumbnail: null, url: "#", views: 95  },
    { id: 3, title: "التفاعلات الكيميائية",       teacher: "م. ياسر محمود", subjectId: 3, duration: "52:05", thumbnail: null, url: "#", views: 67  },
  ],
  notifications: [
    { id: 1, title: "موعد الاختبار الشهري",    body: "تذكير: الاختبار الشهري لمادة الرياضيات سيكون يوم الأحد القادم الساعة 9 صباحاً.", date: "2024-03-08", type: "exam",     read: false },
    { id: 2, title: "إشعار الأقساط",           body: "يرجى سداد قسط شهر مارس قبل نهاية الأسبوع الحالي لتجنب أي تأخير.",            date: "2024-03-06", type: "payment",  read: false },
    { id: 3, title: "تعديل الجدول الدراسي",    body: "تم تعديل جدول مادة الفيزياء ليوم الاثنين ليصبح الساعة 11 صباحاً بدلاً من 10.", date: "2024-03-05", type: "schedule", read: true  },
    { id: 4, title: "نتائج الاختبار اليومي",   body: "تم رفع درجات الاختبار اليومي لمادة الرياضيات، يمكنكم الاطلاع عليها الآن.",    date: "2024-03-04", type: "grade",    read: true  },
  ],
  groups: ["IDP", "NEP", "NAP"],
  accounts: [], // { studentId, studentUsername, studentPasswordHash, parentUsername, parentPasswordHash }
  centerSettings: { name: "مركز نون التعليمي", slogan: "نحو مستقبل أكاديمي مشرق" },
};

// ─── STYLES ───────────────────────────────────────────────────────────────────
const S = {
  mobileFrame: { maxWidth: 430, margin: "0 auto", minHeight: "100vh", background: "#F4F5FA", position: "relative", overflow: "hidden", boxShadow: "0 0 60px rgba(0,0,0,0.15)" },
  loginBg: { minHeight: "100vh", background: "linear-gradient(160deg, #1A1D2E 60%, #2E3150 100%)", display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center", padding: 24, position: "relative", overflow: "hidden" },
  loginCard: { width: "100%", background: "rgba(255,255,255,0.05)", backdropFilter: "blur(20px)", borderRadius: 24, padding: 28, border: "1px solid rgba(255,255,255,0.1)" },
  header: { background: "#1A1D2E", padding: "14px 18px", display: "flex", alignItems: "center", justifyContent: "space-between", position: "sticky", top: 0, zIndex: 100 },
  bottomNav: { position: "fixed", bottom: 0, left: "50%", transform: "translateX(-50%)", width: "100%", maxWidth: 430, background: "#1A1D2E", display: "flex", justifyContent: "space-around", alignItems: "center", padding: "10px 0 18px", zIndex: 200, borderTop: "1px solid rgba(255,255,255,0.08)" },
  card: { background: "#FFFFFF", borderRadius: 20, padding: 16, marginBottom: 12, boxShadow: "0 4px 20px rgba(0,0,0,0.06)" },
  btnPrimary: { background: "linear-gradient(135deg, #FF5A5F, #FF8086)", color: "#fff", border: "none", borderRadius: 14, padding: "13px 24px", fontSize: 15, fontWeight: 700, cursor: "pointer", width: "100%", fontFamily: "'Cairo', sans-serif", boxShadow: "0 8px 24px rgba(255,90,95,0.3)", transition: "opacity 0.2s" },
  btnSecondary: { background: "rgba(124,111,235,0.12)", color: "#7C6FEB", border: "1px solid rgba(124,111,235,0.3)", borderRadius: 12, padding: "10px 18px", fontSize: 13, fontWeight: 600, cursor: "pointer", fontFamily: "'Cairo', sans-serif" },
  btnDanger: { background: "rgba(255,90,95,0.10)", color: "#FF5A5F", border: "1px solid rgba(255,90,95,0.25)", borderRadius: 12, padding: "10px 18px", fontSize: 13, fontWeight: 600, cursor: "pointer", fontFamily: "'Cairo', sans-serif" },
  input: { width: "100%", background: "rgba(255,255,255,0.08)", border: "1px solid rgba(255,255,255,0.15)", borderRadius: 12, padding: "12px 14px", color: "#fff", fontSize: 14, fontFamily: "'Cairo', sans-serif", outline: "none", boxSizing: "border-box", direction: "rtl" },
  inputLight: { width: "100%", background: "#F4F5FA", border: "1px solid #E0E2EF", borderRadius: 12, padding: "12px 14px", color: "#1A1D2E", fontSize: 14, fontFamily: "'Cairo', sans-serif", outline: "none", boxSizing: "border-box", direction: "rtl" },
  avatar: (color = "#FF5A5F", size = 44) => ({ width: size, height: size, borderRadius: size / 2.5, background: `linear-gradient(135deg, ${color}, ${color}99)`, display: "flex", alignItems: "center", justifyContent: "center", color: "#fff", fontWeight: 700, fontSize: size * 0.38, flexShrink: 0 }),
  badge: (color = "#FF5A5F") => ({ background: color, color: "#fff", borderRadius: 20, padding: "3px 10px", fontSize: 11, fontWeight: 700, display: "inline-block" }),
  tag: (color = "#7C6FEB") => ({ background: `${color}18`, color, borderRadius: 8, padding: "3px 9px", fontSize: 11, fontWeight: 600 }),
  sectionTitle: { fontSize: 16, fontWeight: 800, color: "#1A1D2E", marginBottom: 12, display: "flex", alignItems: "center", gap: 8 },
  pageContent: { padding: "14px 14px 100px" },
};

// ─── ICONS ────────────────────────────────────────────────────────────────────
const Icon = ({ name, size = 22, color = "currentColor" }) => {
  const p = { fill: "none", stroke: color, strokeWidth: "2", strokeLinecap: "round", strokeLinejoin: "round" };
  const icons = {
    home:      <svg width={size} height={size} viewBox="0 0 24 24" {...p}><path d="M3 9l9-7 9 7v11a2 2 0 01-2 2H5a2 2 0 01-2-2z"/><polyline points="9,22 9,12 15,12 15,22"/></svg>,
    users:     <svg width={size} height={size} viewBox="0 0 24 24" {...p}><path d="M17 21v-2a4 4 0 00-4-4H5a4 4 0 00-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 00-3-3.87M16 3.13a4 4 0 010 7.75"/></svg>,
    book:      <svg width={size} height={size} viewBox="0 0 24 24" {...p}><path d="M4 19.5A2.5 2.5 0 016.5 17H20"/><path d="M6.5 2H20v20H6.5A2.5 2.5 0 014 19.5v-15A2.5 2.5 0 016.5 2z"/></svg>,
    bell:      <svg width={size} height={size} viewBox="0 0 24 24" {...p}><path d="M18 8A6 6 0 006 8c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.73 21a2 2 0 01-3.46 0"/></svg>,
    settings:  <svg width={size} height={size} viewBox="0 0 24 24" {...p}><circle cx="12" cy="12" r="3"/><path d="M19.07 4.93l-1.41 1.41M4.93 4.93l1.41 1.41M20 12h-2M6 12H4M19.07 19.07l-1.41-1.41M4.93 19.07l1.41-1.41M12 20v-2M12 6V4"/></svg>,
    calendar:  <svg width={size} height={size} viewBox="0 0 24 24" {...p}><rect x="3" y="4" width="18" height="18" rx="2"/><line x1="16" y1="2" x2="16" y2="6"/><line x1="8" y1="2" x2="8" y2="6"/><line x1="3" y1="10" x2="21" y2="10"/></svg>,
    star:      <svg width={size} height={size} viewBox="0 0 24 24" {...p}><polygon points="12,2 15.09,8.26 22,9.27 17,14.14 18.18,21.02 12,17.77 5.82,21.02 7,14.14 2,9.27 8.91,8.26 12,2"/></svg>,
    video:     <svg width={size} height={size} viewBox="0 0 24 24" {...p}><polygon points="23,7 16,12 23,17 23,7"/><rect x="1" y="5" width="15" height="14" rx="2"/></svg>,
    play:      <svg width={size} height={size} viewBox="0 0 24 24" fill={color} stroke="none"><polygon points="5,3 19,12 5,21 5,3"/></svg>,
    plus:      <svg width={size} height={size} viewBox="0 0 24 24" {...p} strokeWidth="2.5"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>,
    edit:      <svg width={size} height={size} viewBox="0 0 24 24" {...p}><path d="M11 4H4a2 2 0 00-2 2v14a2 2 0 002 2h14a2 2 0 002-2v-7"/><path d="M18.5 2.5a2.121 2.121 0 013 3L12 15l-4 1 1-4 9.5-9.5z"/></svg>,
    trash:     <svg width={size} height={size} viewBox="0 0 24 24" {...p}><polyline points="3,6 5,6 21,6"/><path d="M19 6v14a2 2 0 01-2 2H7a2 2 0 01-2-2V6m3 0V4a1 1 0 011-1h4a1 1 0 011 1v2"/></svg>,
    check:     <svg width={size} height={size} viewBox="0 0 24 24" {...p} strokeWidth="2.5"><polyline points="20,6 9,17 4,12"/></svg>,
    x:         <svg width={size} height={size} viewBox="0 0 24 24" {...p} strokeWidth="2.5"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>,
    chevLeft:  <svg width={size} height={size} viewBox="0 0 24 24" {...p} strokeWidth="2.5"><polyline points="15,18 9,12 15,6"/></svg>,
    dollar:    <svg width={size} height={size} viewBox="0 0 24 24" {...p}><line x1="12" y1="1" x2="12" y2="23"/><path d="M17 5H9.5a3.5 3.5 0 000 7h5a3.5 3.5 0 010 7H6"/></svg>,
    logout:    <svg width={size} height={size} viewBox="0 0 24 24" {...p}><path d="M9 21H5a2 2 0 01-2-2V5a2 2 0 012-2h4"/><polyline points="16,17 21,12 16,7"/><line x1="21" y1="12" x2="9" y2="12"/></svg>,
    chart:     <svg width={size} height={size} viewBox="0 0 24 24" {...p}><line x1="18" y1="20" x2="18" y2="10"/><line x1="12" y1="20" x2="12" y2="4"/><line x1="6" y1="20" x2="6" y2="14"/><line x1="2" y1="20" x2="22" y2="20"/></svg>,
    send:      <svg width={size} height={size} viewBox="0 0 24 24" {...p}><line x1="22" y1="2" x2="11" y2="13"/><polygon points="22,2 15,22 11,13 2,9 22,2"/></svg>,
    key:       <svg width={size} height={size} viewBox="0 0 24 24" {...p}><path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 11-7.778 7.778 5.5 5.5 0 017.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/></svg>,
    copy:      <svg width={size} height={size} viewBox="0 0 24 24" {...p}><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 01-2-2V4a2 2 0 012-2h9a2 2 0 012 2v1"/></svg>,
    eye:       <svg width={size} height={size} viewBox="0 0 24 24" {...p}><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>,
    eyeOff:    <svg width={size} height={size} viewBox="0 0 24 24" {...p}><path d="M17.94 17.94A10.07 10.07 0 0112 20c-7 0-11-8-11-8a18.45 18.45 0 015.06-5.94M9.9 4.24A9.12 9.12 0 0112 4c7 0 11 8 11 8a18.5 18.5 0 01-2.16 3.19M1 1l22 22"/></svg>,
    refresh:   <svg width={size} height={size} viewBox="0 0 24 24" {...p}><polyline points="23,4 23,10 17,10"/><path d="M20.49 15a9 9 0 11-2.12-9.36L23 10"/></svg>,
  };
  return icons[name] || null;
};

// ─── SHARED COMPONENTS ────────────────────────────────────────────────────────
const StatCard = ({ label, value, color, icon }) => (
  <div style={{ background: "#fff", borderRadius: 18, padding: "14px 12px", display: "flex", flexDirection: "column", gap: 8, flex: 1, boxShadow: "0 4px 20px rgba(0,0,0,0.06)" }}>
    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start" }}>
      <div style={S.avatar(color, 34)}><Icon name={icon} size={15} color="#fff" /></div>
      <div style={{ fontSize: 20, fontWeight: 800, color: "#1A1D2E" }}>{value}</div>
    </div>
    <div style={{ fontSize: 11, color: "#8892A4", fontWeight: 600 }}>{label}</div>
  </div>
);

const Modal = ({ show, onClose, title, children }) => {
  if (!show) return null;
  return (
    <div style={{ position: "fixed", inset: 0, background: "rgba(26,29,46,0.7)", backdropFilter: "blur(4px)", zIndex: 1000, display: "flex", alignItems: "flex-end", justifyContent: "center" }} onClick={onClose}>
      <div style={{ background: "#fff", borderRadius: "24px 24px 0 0", padding: 22, width: "100%", maxWidth: 430, maxHeight: "88vh", overflowY: "auto" }} onClick={e => e.stopPropagation()}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 18 }}>
          <h3 style={{ margin: 0, fontSize: 17, fontWeight: 800, color: "#1A1D2E" }}>{title}</h3>
          <button onClick={onClose} style={{ background: "#F4F5FA", border: "none", borderRadius: 10, width: 32, height: 32, cursor: "pointer", display: "flex", alignItems: "center", justifyContent: "center" }}>
            <Icon name="x" size={15} color="#8892A4" />
          </button>
        </div>
        {children}
      </div>
    </div>
  );
};

const ProgressBar = ({ value, max, color }) => {
  const pct = Math.min(100, max > 0 ? (value / max) * 100 : 0);
  return (
    <div style={{ background: "#F0F1FA", borderRadius: 8, height: 8, overflow: "hidden" }}>
      <div style={{ width: `${pct}%`, height: "100%", background: `linear-gradient(90deg, ${color}, ${color}88)`, borderRadius: 8, transition: "width 0.5s ease" }} />
    </div>
  );
};

const Toast = ({ msg, onClose }) => {
  useEffect(() => { if (msg) { const t = setTimeout(onClose, 2800); return () => clearTimeout(t); } }, [msg]);
  if (!msg) return null;
  return (
    <div style={{ position: "fixed", top: 76, left: "50%", transform: "translateX(-50%)", background: "#1A1D2E", color: "#fff", borderRadius: 14, padding: "11px 20px", fontSize: 13, fontWeight: 600, zIndex: 3000, boxShadow: "0 8px 32px rgba(0,0,0,0.25)", whiteSpace: "nowrap", maxWidth: "92%", textAlign: "center" }}>
      {msg}
    </div>
  );
};

const Label = ({ children }) => (
  <div style={{ fontSize: 12, color: "#8892A4", fontWeight: 600, marginBottom: 6 }}>{children}</div>
);

const subjectColor = (subjects, subjectId) => subjects.find(s => s.id === subjectId)?.color || "#7C6FEB";

// ─── FIRST-TIME SETUP (if no admin config exists) ────────────────────────────
const FirstTimeSetup = ({ onDone }) => {
  const [form, setForm] = useState({ name: "", username: "", password: "", confirm: "" });
  const [err, setErr] = useState("");
  const [loading, setLoading] = useState(false);
  const [showPwd, setShowPwd] = useState(false);

  const validate = () => {
    if (!form.name.trim())       return "يرجى إدخال اسم المسؤول";
    if (!form.username.trim())   return "يرجى إدخال اسم المستخدم";
    if (form.username.length < 4) return "اسم المستخدم 4 أحرف على الأقل";
    if (form.password.length < 8) return "كلمة المرور 8 أحرف على الأقل";
    if (!/[A-Z]/.test(form.password)) return "يجب أن تحتوي على حرف كبير واحد على الأقل";
    if (!/[0-9]/.test(form.password)) return "يجب أن تحتوي على رقم واحد على الأقل";
    if (form.password !== form.confirm) return "كلمتا المرور غير متطابقتين";
    return null;
  };

  const handleSetup = async () => {
    const e = validate(); if (e) { setErr(e); return; }
    setLoading(true);
    const hash = await hashPassword(form.password);
    saveAuthCfg({ adminUsername: form.username.trim().toLowerCase(), adminHash: hash, adminName: form.name.trim(), setupAt: new Date().toISOString() });
    addAuditEvent("setup", form.username, "initial admin setup");
    onDone();
  };

  const strength = (() => {
    const pw = form.password;
    if (!pw) return 0;
    let s = 0;
    if (pw.length >= 8)  s++;
    if (pw.length >= 12) s++;
    if (/[A-Z]/.test(pw)) s++;
    if (/[0-9]/.test(pw)) s++;
    if (/[^A-Za-z0-9]/.test(pw)) s++;
    return s;
  })();
  const strengthLabel = ["", "ضعيفة جداً", "ضعيفة", "مقبولة", "جيدة", "قوية جداً"];
  const strengthColor = ["", "#FF5A5F", "#FF8C42", "#FFB347", "#7C6FEB", "#2DD4BF"];

  return (
    <div style={S.loginBg}>
      <div style={{ position: "absolute", top: -80, right: -80, width: 220, height: 220, borderRadius: "50%", background: "rgba(255,90,95,0.07)", pointerEvents: "none" }} />
      <div style={{ textAlign: "center", marginBottom: 28 }}>
        <div style={{ width: 72, height: 72, borderRadius: 20, background: "linear-gradient(135deg, #FF5A5F, #FF8C42)", display: "flex", alignItems: "center", justifyContent: "center", margin: "0 auto 12px", boxShadow: "0 12px 32px rgba(255,90,95,0.35)" }}>
          <span style={{ fontSize: 32, fontWeight: 900, color: "#fff" }}>ن</span>
        </div>
        <h1 style={{ color: "#fff", fontSize: 20, fontWeight: 900, margin: 0 }}>مركز نون التعليمي</h1>
        <p style={{ color: "rgba(255,255,255,0.4)", fontSize: 12, marginTop: 4 }}>إعداد حساب الإدارة — مرة واحدة فقط</p>
      </div>

      <div style={S.loginCard}>
        <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 18, background: "rgba(124,111,235,0.12)", borderRadius: 12, padding: "10px 14px" }}>
          <span style={{ fontSize: 18 }}>🔐</span>
          <p style={{ color: "rgba(255,255,255,0.6)", fontSize: 11, margin: 0, lineHeight: 1.5 }}>هذا الإعداد يُنفَّذ مرة واحدة فقط. اختر بيانات دخول قوية واحتفظ بها.</p>
        </div>

        {[["name","الاسم الكامل للمسؤول","text"],["username","اسم المستخدم (بالإنجليزية)","text"]].map(([k,lbl,t]) => (
          <div key={k} style={{ marginBottom: 10 }}>
            <label style={{ color: "rgba(255,255,255,0.5)", fontSize: 11, display: "block", marginBottom: 5 }}>{lbl}</label>
            <input style={S.input} type={t} value={form[k]} onChange={e => setForm(p => ({ ...p, [k]: e.target.value }))} placeholder={lbl} autoComplete="off" />
          </div>
        ))}

        {[["password","كلمة المرور"],["confirm","تأكيد كلمة المرور"]].map(([k,lbl]) => (
          <div key={k} style={{ marginBottom: 10 }}>
            <label style={{ color: "rgba(255,255,255,0.5)", fontSize: 11, display: "block", marginBottom: 5 }}>{lbl}</label>
            <div style={{ position: "relative" }}>
              <input style={{ ...S.input, paddingLeft: 40 }} type={showPwd ? "text" : "password"} value={form[k]}
                onChange={e => setForm(p => ({ ...p, [k]: e.target.value }))} placeholder="••••••••" autoComplete="new-password" />
              <button onClick={() => setShowPwd(x => !x)} style={{ position: "absolute", left: 12, top: "50%", transform: "translateY(-50%)", background: "none", border: "none", cursor: "pointer" }}>
                <Icon name={showPwd ? "eyeOff" : "eye"} size={16} color="rgba(255,255,255,0.35)" />
              </button>
            </div>
          </div>
        ))}

        {form.password && (
          <div style={{ marginBottom: 10 }}>
            <div style={{ display: "flex", gap: 3, marginBottom: 4 }}>
              {[1,2,3,4,5].map(i => (
                <div key={i} style={{ flex: 1, height: 4, borderRadius: 4, background: i <= strength ? strengthColor[strength] : "rgba(255,255,255,0.1)", transition: "all 0.3s" }} />
              ))}
            </div>
            <div style={{ fontSize: 10, color: strengthColor[strength] || "rgba(255,255,255,0.3)" }}>{strengthLabel[strength]}</div>
          </div>
        )}

        {err && <div style={{ background: "rgba(255,90,95,0.15)", border: "1px solid rgba(255,90,95,0.3)", borderRadius: 10, padding: "8px 12px", marginBottom: 10, fontSize: 12, color: "#FF8086" }}>{err}</div>}

        <button onClick={handleSetup} disabled={loading} style={{ ...S.btnPrimary, marginTop: 4 }}>
          {loading ? "جاري الحفظ..." : "إنشاء حساب الإدارة →"}
        </button>
      </div>
    </div>
  );
};

// ─── LOGIN ────────────────────────────────────────────────────────────────────
const LoginScreen = ({ onLogin, data }) => {
  const [u, setU]           = useState("");
  const [p, setP]           = useState("");
  const [err, setErr]       = useState("");
  const [loading, setLoading] = useState(false);
  const [showPwd, setShowPwd] = useState(false);
  const [lockout, setLockout] = useState(false);

  const tryLogin = async () => {
    if (!u.trim() || !p.trim()) { setErr("يرجى إدخال اسم المستخدم وكلمة المرور"); return; }
    setLoading(true); setErr(""); setLockout(false);
    const result = await attemptLogin(u, p, data);
    if (result.ok) {
      const session = createSession(result.user);
      onLogin(result.user, session.token);
    } else {
      setErr(result.error);
      setLockout(!!result.lockout);
      setLoading(false);
    }
  };

  return (
    <div style={S.loginBg}>
      <div style={{ position: "absolute", top: -80, right: -80, width: 220, height: 220, borderRadius: "50%", background: "rgba(255,90,95,0.07)", pointerEvents: "none" }} />
      <div style={{ position: "absolute", bottom: -60, left: -60, width: 200, height: 200, borderRadius: "50%", background: "rgba(124,111,235,0.07)", pointerEvents: "none" }} />

      <div style={{ textAlign: "center", marginBottom: 32 }}>
        <div style={{ width: 78, height: 78, borderRadius: 22, background: "linear-gradient(135deg, #FF5A5F, #FF8C42)", display: "flex", alignItems: "center", justifyContent: "center", margin: "0 auto 14px", boxShadow: "0 14px 36px rgba(255,90,95,0.4)" }}>
          <span style={{ fontSize: 34, fontWeight: 900, color: "#fff" }}>ن</span>
        </div>
        <h1 style={{ color: "#fff", fontSize: 22, fontWeight: 900, margin: 0 }}>مركز نون التعليمي</h1>
        <p style={{ color: "rgba(255,255,255,0.45)", fontSize: 12, marginTop: 5 }}>نحو مستقبل أكاديمي مشرق</p>
      </div>

      <div style={S.loginCard}>
        <h3 style={{ color: "#fff", margin: "0 0 18px", fontSize: 15, fontWeight: 700, textAlign: "center" }}>تسجيل الدخول</h3>

        <input style={{ ...S.input, marginBottom: 10 }} placeholder="اسم المستخدم" value={u}
          onChange={e => setU(e.target.value)} autoComplete="username" autoCapitalize="none" />

        <div style={{ position: "relative", marginBottom: 4 }}>
          <input style={{ ...S.input, paddingLeft: 40 }} type={showPwd ? "text" : "password"} placeholder="كلمة المرور"
            value={p} onChange={e => setP(e.target.value)} onKeyDown={e => e.key === "Enter" && tryLogin()} autoComplete="current-password" />
          <button onClick={() => setShowPwd(x => !x)} style={{ position: "absolute", left: 12, top: "50%", transform: "translateY(-50%)", background: "none", border: "none", cursor: "pointer" }}>
            <Icon name={showPwd ? "eyeOff" : "eye"} size={17} color="rgba(255,255,255,0.35)" />
          </button>
        </div>

        {err && (
          <div style={{ background: lockout ? "rgba(255,90,95,0.2)" : "rgba(255,90,95,0.1)", border: `1px solid rgba(255,90,95,${lockout ? "0.5" : "0.25"})`, borderRadius: 10, padding: "9px 12px", marginTop: 8, marginBottom: 4, display: "flex", gap: 8, alignItems: "flex-start" }}>
            <span style={{ flexShrink: 0, marginTop: 1 }}>{lockout ? "🔒" : "⚠️"}</span>
            <span style={{ fontSize: 12, color: "#FF8086", lineHeight: 1.5 }}>{err}</span>
          </div>
        )}

        <button style={{ ...S.btnPrimary, marginTop: 12, opacity: loading ? 0.7 : 1 }} onClick={tryLogin} disabled={loading || lockout}>
          {loading ? "جاري التحقق..." : "دخول"}
        </button>

        <div style={{ marginTop: 16, display: "flex", alignItems: "center", gap: 8 }}>
          <div style={{ flex: 1, height: 1, background: "rgba(255,255,255,0.08)" }} />
          <span style={{ fontSize: 10, color: "rgba(255,255,255,0.2)" }}>مؤمَّن بتشفير SHA-256</span>
          <div style={{ flex: 1, height: 1, background: "rgba(255,255,255,0.08)" }} />
        </div>
      </div>
    </div>
  );
};

// ─── HEADER & NAV HELPERS ─────────────────────────────────────────────────────
const HeaderBtn = ({ icon, color = "#fff", bg = "rgba(255,255,255,0.08)", badge, onClick, title }) => (
  <div style={{ position: "relative" }}>
    <button onClick={onClick} title={title} style={{ background: bg, border: badge ? "none" : bg === "rgba(255,255,255,0.08)" ? "none" : `1px solid ${color}44`, borderRadius: 10, width: 36, height: 36, cursor: "pointer", display: "flex", alignItems: "center", justifyContent: "center" }}>
      <Icon name={icon} size={17} color={color} />
    </button>
    {badge > 0 && <div style={{ position: "absolute", top: -4, left: -4, width: 17, height: 17, borderRadius: 9, background: "#FF5A5F", display: "flex", alignItems: "center", justifyContent: "center", fontSize: 9, color: "#fff", fontWeight: 700, border: "2px solid #1A1D2E" }}>{badge}</div>}
  </div>
);

const BottomNav = ({ items, active, onSelect, activeColor }) => (
  <div style={S.bottomNav}>
    {items.map(item => {
      const isActive = active === item.key;
      return (
        <button key={item.key} onClick={() => onSelect(item.key)} style={{ background: "none", border: "none", cursor: "pointer", display: "flex", flexDirection: "column", alignItems: "center", gap: 3, position: "relative", padding: "0 6px" }}>
          <div style={{ width: 42, height: 42, borderRadius: 13, background: isActive ? `linear-gradient(135deg, ${activeColor}, ${activeColor}cc)` : "transparent", display: "flex", alignItems: "center", justifyContent: "center", transition: "all 0.2s", boxShadow: isActive ? `0 5px 18px ${activeColor}44` : "none" }}>
            <Icon name={item.icon} size={19} color={isActive ? "#fff" : "#8892A4"} />
          </div>
          {item.badge > 0 && <div style={{ position: "absolute", top: 0, right: 2, width: 15, height: 15, borderRadius: 8, background: "#FF5A5F", fontSize: 8, color: "#fff", display: "flex", alignItems: "center", justifyContent: "center", fontWeight: 700, border: "2px solid #1A1D2E" }}>{item.badge}</div>}
          <span style={{ fontSize: 9, color: isActive ? activeColor : "#8892A4", fontWeight: 600 }}>{item.label}</span>
        </button>
      );
    })}
  </div>
);

// ─── ADMIN DASHBOARD ──────────────────────────────────────────────────────────
const AdminDashboard = ({ data, setData, user, onLogout, toast }) => {
  const [tab, setTab] = useState("home");
  const [showNotifModal, setShowNotifModal] = useState(false);
  const unread = data.notifications.filter(n => !n.read).length;

  const navItems = [
    { key: "home",      icon: "home",     label: "الرئيسية"   },
    { key: "students",  icon: "users",    label: "الطلاب"     },
    { key: "grades",    icon: "chart",    label: "الدرجات"    },
    { key: "videos",    icon: "video",    label: "الفيديو"    },
    { key: "accounts",  icon: "key",      label: "الحسابات"   },
    { key: "settings",  icon: "settings", label: "الإعدادات"  },
  ];

  return (
    <div style={{ minHeight: "100vh", background: "#F4F5FA" }}>
      <div style={S.header}>
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <div style={{ width: 36, height: 36, borderRadius: 11, background: "linear-gradient(135deg, #FF5A5F, #FF8C42)", display: "flex", alignItems: "center", justifyContent: "center" }}>
            <span style={{ color: "#fff", fontWeight: 900, fontSize: 17 }}>ن</span>
          </div>
          <div>
            <div style={{ color: "#fff", fontWeight: 800, fontSize: 14 }}>مركز نون التعليمي</div>
            <div style={{ color: "#8892A4", fontSize: 10 }}>لوحة الإدارة</div>
          </div>
        </div>
        <div style={{ display: "flex", gap: 7 }}>
          <HeaderBtn icon="send" onClick={() => setShowNotifModal(true)} title="إرسال إشعار" />
          <HeaderBtn icon="logout" color="#FF5A5F" bg="rgba(255,90,95,0.15)" onClick={onLogout} title="تسجيل الخروج" />
        </div>
      </div>

      <div style={S.pageContent}>
        {tab === "home"     && <AdminHome     data={data} user={user} onSendNotif={() => setShowNotifModal(true)} />}
        {tab === "students" && <AdminStudents  data={data} setData={setData} toast={toast} />}
        {tab === "grades"   && <AdminGrades    data={data} setData={setData} toast={toast} />}
        {tab === "videos"   && <AdminVideos    data={data} setData={setData} toast={toast} />}
        {tab === "accounts" && <AdminAccounts  data={data} setData={setData} toast={toast} />}
        {tab === "settings" && <AdminSettings  data={data} setData={setData} toast={toast} />}
      </div>

      <BottomNav items={navItems} active={tab} onSelect={setTab} activeColor="#FF5A5F" />
      <AdminNotifModal show={showNotifModal} onClose={() => setShowNotifModal(false)} data={data} setData={setData} toast={toast} />
    </div>
  );
};

// ─── ADMIN HOME ───────────────────────────────────────────────────────────────
const AdminHome = ({ data, user, onSendNotif }) => {
  const totalFees = data.students.reduce((s, st) => s + st.fees, 0);
  const totalPaid = data.students.reduce((s, st) => s + st.paid, 0);
  const paidCount = data.students.filter(s => s.paid >= s.fees).length;
  const unread = data.notifications.filter(n => !n.read).length;
  const collPct = totalFees > 0 ? Math.round((totalPaid / totalFees) * 100) : 0;

  return (
    <div>
      {/* Welcome */}
      <div style={{ background: "linear-gradient(135deg, #1A1D2E, #2E3150)", borderRadius: 22, padding: 18, marginBottom: 14, position: "relative", overflow: "hidden" }}>
        <div style={{ position: "absolute", top: -30, left: -30, width: 110, height: 110, borderRadius: "50%", background: "rgba(255,90,95,0.1)" }} />
        <div style={{ fontSize: 11, color: "rgba(255,255,255,0.45)", marginBottom: 3 }}>مرحباً بك 👋</div>
        <div style={{ color: "#fff", fontWeight: 800, fontSize: 17, marginBottom: 10 }}>{user.name}</div>
        <div style={{ display: "flex", gap: 16 }}>
          <div><div style={{ color: "#fff", fontWeight: 900, fontSize: 22 }}>{data.students.length}</div><div style={{ color: "rgba(255,255,255,0.45)", fontSize: 10 }}>طالب مسجّل</div></div>
          <div style={{ width: 1, background: "rgba(255,255,255,0.15)" }} />
          <div><div style={{ color: "#fff", fontWeight: 900, fontSize: 22 }}>{data.exams.length}</div><div style={{ color: "rgba(255,255,255,0.45)", fontSize: 10 }}>امتحان</div></div>
          <div style={{ width: 1, background: "rgba(255,255,255,0.15)" }} />
          <div>
            <div style={{ color: unread > 0 ? "#FF8086" : "#fff", fontWeight: 900, fontSize: 22 }}>{unread}</div>
            <div style={{ color: "rgba(255,255,255,0.45)", fontSize: 10 }}>إشعار غير مقروء</div>
          </div>
        </div>
      </div>

      {/* Stats row */}
      <div style={{ display: "flex", gap: 8, marginBottom: 14 }}>
        <StatCard label="المجموعات"    value={data.groups.length}   color="#7C6FEB" icon="users"    />
        <StatCard label="المواد"       value={data.subjects.length} color="#FF8C42" icon="book"     />
        <StatCard label="الفيديوهات"   value={data.videos.length}   color="#2DD4BF" icon="video"    />
      </div>

      {/* Financial */}
      <div style={{ ...S.card, background: "linear-gradient(135deg, #FF5A5F, #FF8086)", marginBottom: 14 }}>
        <div style={{ fontSize: 12, color: "rgba(255,255,255,0.7)", marginBottom: 6 }}>الملخص المالي</div>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-end", marginBottom: 10 }}>
          <div>
            <div style={{ fontSize: 24, fontWeight: 900, color: "#fff" }}>{totalPaid.toLocaleString()} <span style={{ fontSize: 13 }}>د.ع</span></div>
            <div style={{ fontSize: 11, color: "rgba(255,255,255,0.65)", marginTop: 2 }}>من أصل {totalFees.toLocaleString()} د.ع</div>
          </div>
          <div style={{ textAlign: "left" }}>
            <div style={{ fontSize: 30, fontWeight: 900, color: "#fff" }}>{collPct}%</div>
            <div style={{ fontSize: 10, color: "rgba(255,255,255,0.65)" }}>نسبة التحصيل</div>
          </div>
        </div>
        <div style={{ background: "rgba(255,255,255,0.25)", borderRadius: 8, height: 7, overflow: "hidden" }}>
          <div style={{ width: `${collPct}%`, height: "100%", background: "#fff", borderRadius: 8 }} />
        </div>
        <div style={{ marginTop: 6, fontSize: 11, color: "rgba(255,255,255,0.7)" }}>{paidCount} من {data.students.length} سدّد بالكامل</div>
      </div>

      {/* Quick notif button */}
      <button onClick={onSendNotif} style={{ ...S.btnPrimary, marginBottom: 14, display: "flex", alignItems: "center", justifyContent: "center", gap: 8 }}>
        <Icon name="send" size={16} color="#fff" /> إرسال إشعار للطلاب وأولياء الأمور
      </button>

      {/* Students list */}
      <div style={S.sectionTitle}><Icon name="users" size={17} color="#FF5A5F" /> الطلاب</div>
      {data.students.map(st => {
        const pct = st.fees > 0 ? (st.paid / st.fees) * 100 : 0;
        const sc = pct >= 100 ? "#2DD4BF" : pct >= 50 ? "#FF8C42" : "#FF5A5F";
        return (
          <div key={st.id} style={{ ...S.card, display: "flex", alignItems: "center", gap: 12 }}>
            <div style={S.avatar(sc)}>{st.avatar}</div>
            <div style={{ flex: 1 }}>
              <div style={{ fontWeight: 700, fontSize: 13, color: "#1A1D2E" }}>{st.name}</div>
              <div style={{ display: "flex", alignItems: "center", gap: 5, marginTop: 2 }}>
                <span style={S.tag("#7C6FEB")}>{st.group}</span>
                <span style={{ fontSize: 10, color: "#8892A4" }}>{st.phone}</span>
              </div>
              <div style={{ marginTop: 6 }}>
                <ProgressBar value={st.paid} max={st.fees} color={sc} />
                <div style={{ fontSize: 10, color: "#8892A4", marginTop: 2 }}>{st.paid.toLocaleString()} / {st.fees.toLocaleString()} د.ع</div>
              </div>
            </div>
            <div style={S.badge(sc)}>{Math.round(pct)}%</div>
          </div>
        );
      })}
    </div>
  );
};

// ─── ADMIN STUDENTS ───────────────────────────────────────────────────────────
const AdminStudents = ({ data, setData, toast }) => {
  const [showModal, setShowModal] = useState(false);
  const [editSt, setEditSt] = useState(null);
  const [filterG, setFilterG] = useState("الكل");
  const emptyForm = { name: "", parentName: "", phone: "", group: data.groups[0] || "IDP", fees: 150000, paid: 0 };
  const [form, setForm] = useState(emptyForm);

  const filtered = filterG === "الكل" ? data.students : data.students.filter(s => s.group === filterG);

  const openAdd  = () => { setEditSt(null); setForm(emptyForm); setShowModal(true); };
  const openEdit = st => { setEditSt(st); setForm({ ...st }); setShowModal(true); };

  const save = () => {
    if (!form.name.trim()) { toast("يرجى إدخال اسم الطالب"); return; }
    const avatar = form.name.trim()[0];
    if (editSt) {
      setData(d => ({ ...d, students: d.students.map(s => s.id === editSt.id ? { ...form, id: s.id, avatar } : s) }));
      toast("تم تحديث بيانات الطالب ✓");
    } else {
      const id = Math.max(0, ...data.students.map(s => s.id)) + 1;
      setData(d => ({ ...d, students: [...d.students, { ...form, id, avatar, fees: Number(form.fees), paid: Number(form.paid) }] }));
      toast("تم إضافة الطالب ✓");
    }
    setShowModal(false);
  };

  const del = id => { setData(d => ({ ...d, students: d.students.filter(s => s.id !== id), grades: d.grades.filter(g => g.studentId !== id), accounts: d.accounts.filter(a => a.studentId !== id) })); toast("تم حذف الطالب"); };

  return (
    <div>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 12 }}>
        <div style={S.sectionTitle}><Icon name="users" size={17} color="#7C6FEB" /> الطلاب ({data.students.length})</div>
        <button onClick={openAdd} style={{ background: "linear-gradient(135deg, #7C6FEB, #9B8FF5)", border: "none", borderRadius: 11, padding: "7px 13px", cursor: "pointer", display: "flex", alignItems: "center", gap: 5, color: "#fff", fontSize: 12, fontWeight: 700, fontFamily: "'Cairo', sans-serif" }}>
          <Icon name="plus" size={15} color="#fff" /> إضافة
        </button>
      </div>

      <div style={{ display: "flex", gap: 7, marginBottom: 14, overflowX: "auto", paddingBottom: 3 }}>
        {["الكل", ...data.groups].map(g => (
          <button key={g} onClick={() => setFilterG(g)} style={{ background: filterG === g ? "linear-gradient(135deg, #7C6FEB, #9B8FF5)" : "#fff", color: filterG === g ? "#fff" : "#8892A4", border: "none", borderRadius: 10, padding: "5px 13px", cursor: "pointer", fontSize: 12, fontWeight: 600, fontFamily: "'Cairo', sans-serif", whiteSpace: "nowrap", boxShadow: filterG === g ? "0 3px 12px rgba(124,111,235,0.3)" : "0 2px 8px rgba(0,0,0,0.05)" }}>
            {g}
          </button>
        ))}
      </div>

      {filtered.map(st => {
        const pct = st.fees > 0 ? (st.paid / st.fees) * 100 : 0;
        const sc = pct >= 100 ? "#2DD4BF" : pct >= 50 ? "#FF8C42" : "#FF5A5F";
        return (
          <div key={st.id} style={S.card}>
            <div style={{ display: "flex", alignItems: "center", gap: 11, marginBottom: 9 }}>
              <div style={S.avatar(sc)}>{st.avatar}</div>
              <div style={{ flex: 1 }}>
                <div style={{ fontWeight: 700, fontSize: 13, color: "#1A1D2E" }}>{st.name}</div>
                <div style={{ display: "flex", gap: 5, marginTop: 2, flexWrap: "wrap" }}>
                  <span style={S.tag("#7C6FEB")}>{st.group}</span>
                  <span style={{ fontSize: 10, color: "#8892A4" }}>ولي: {st.parentName}</span>
                  <span style={{ fontSize: 10, color: "#8892A4" }}>{st.phone}</span>
                </div>
              </div>
              <div style={{ display: "flex", gap: 5 }}>
                <button onClick={() => openEdit(st)} style={{ background: "#F4F5FA", border: "none", borderRadius: 9, width: 30, height: 30, cursor: "pointer", display: "flex", alignItems: "center", justifyContent: "center" }}><Icon name="edit" size={13} color="#7C6FEB" /></button>
                <button onClick={() => del(st.id)} style={{ background: "#FFF0F0", border: "none", borderRadius: 9, width: 30, height: 30, cursor: "pointer", display: "flex", alignItems: "center", justifyContent: "center" }}><Icon name="trash" size={13} color="#FF5A5F" /></button>
              </div>
            </div>
            <div style={{ display: "flex", justifyContent: "space-between", fontSize: 11, color: "#8892A4", marginBottom: 5 }}>
              <span>الأقساط: {st.paid.toLocaleString()} / {st.fees.toLocaleString()} د.ع</span>
              <span style={{ color: sc, fontWeight: 700 }}>{Math.round(pct)}%</span>
            </div>
            <ProgressBar value={st.paid} max={st.fees} color={sc} />
          </div>
        );
      })}

      <Modal show={showModal} onClose={() => setShowModal(false)} title={editSt ? "تعديل بيانات الطالب" : "إضافة طالب جديد"}>
        {[["name","اسم الطالب"],["parentName","اسم ولي الأمر"],["phone","رقم الهاتف"]].map(([k,lbl]) => (
          <div key={k} style={{ marginBottom: 11 }}><Label>{lbl}</Label>
            <input style={S.inputLight} value={form[k]} onChange={e => setForm(p => ({ ...p, [k]: e.target.value }))} placeholder={lbl} />
          </div>
        ))}
        <div style={{ marginBottom: 11 }}><Label>المجموعة</Label>
          <select style={S.inputLight} value={form.group} onChange={e => setForm(p => ({ ...p, group: e.target.value }))}>
            {data.groups.map(g => <option key={g}>{g}</option>)}
          </select>
        </div>
        {[["fees","إجمالي الرسوم (د.ع)"],["paid","المبلغ المدفوع (د.ع)"]].map(([k,lbl]) => (
          <div key={k} style={{ marginBottom: 11 }}><Label>{lbl}</Label>
            <input style={S.inputLight} type="number" value={form[k]} onChange={e => setForm(p => ({ ...p, [k]: Number(e.target.value) }))} />
          </div>
        ))}
        <button onClick={save} style={{ ...S.btnPrimary, marginTop: 4 }}>{editSt ? "حفظ التعديلات" : "إضافة الطالب"}</button>
      </Modal>
    </div>
  );
};

// ─── ADMIN GRADES ─────────────────────────────────────────────────────────────
const AdminGrades = ({ data, setData, toast }) => {
  const [selSt, setSelSt] = useState(null);
  const [showExam, setShowExam] = useState(false);
  const [showGrade, setShowGrade] = useState(false);
  const [examForm, setExamForm] = useState({ name: "", subjectId: "", maxScore: 100, date: "" });
  const [gradeForm, setGradeForm] = useState({ examId: "", score: "" });

  const saveExam = () => {
    if (!examForm.name || !examForm.subjectId) { toast("يرجى تعبئة اسم الامتحان والمادة"); return; }
    const id = Math.max(0, ...data.exams.map(e => e.id)) + 1;
    setData(d => ({ ...d, exams: [...d.exams, { ...examForm, id, subjectId: Number(examForm.subjectId), maxScore: Number(examForm.maxScore) }] }));
    toast("تم إضافة الامتحان ✓"); setShowExam(false);
    setExamForm({ name: "", subjectId: "", maxScore: 100, date: "" });
  };

  const saveGrade = () => {
    if (!selSt || !gradeForm.examId || gradeForm.score === "") { toast("يرجى اختيار الامتحان وإدخال الدرجة"); return; }
    const exam = data.exams.find(e => e.id === Number(gradeForm.examId));
    if (exam && Number(gradeForm.score) > exam.maxScore) { toast(`الدرجة لا تتجاوز ${exam.maxScore}`); return; }
    const sid = selSt.id, eid = Number(gradeForm.examId), sc = Number(gradeForm.score);
    const exists = data.grades.find(g => g.studentId === sid && g.examId === eid);
    setData(d => ({ ...d, grades: exists ? d.grades.map(g => g.studentId === sid && g.examId === eid ? { ...g, score: sc } : g) : [...d.grades, { studentId: sid, examId: eid, score: sc }] }));
    toast("تم حفظ الدرجة ✓"); setShowGrade(false); setGradeForm({ examId: "", score: "" });
  };

  const delExam = id => { setData(d => ({ ...d, exams: d.exams.filter(e => e.id !== id), grades: d.grades.filter(g => g.examId !== id) })); toast("تم حذف الامتحان"); };
  const delGrade = (sid, eid) => { setData(d => ({ ...d, grades: d.grades.filter(g => !(g.studentId === sid && g.examId === eid)) })); toast("تم حذف الدرجة"); };
  const getGrade = (sid, eid) => data.grades.find(g => g.studentId === sid && g.examId === eid);

  return (
    <div>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 12 }}>
        <div style={S.sectionTitle}><Icon name="chart" size={17} color="#2DD4BF" /> إدارة الدرجات</div>
        <div style={{ display: "flex", gap: 6 }}>
          <button onClick={() => setShowExam(true)} style={{ background: "linear-gradient(135deg, #2DD4BF, #20B2AA)", border: "none", borderRadius: 11, padding: "7px 11px", cursor: "pointer", color: "#fff", fontSize: 11, fontWeight: 700, fontFamily: "'Cairo', sans-serif", display: "flex", alignItems: "center", gap: 4 }}>
            <Icon name="plus" size={13} color="#fff" /> امتحان
          </button>
        </div>
      </div>

      <div style={{ marginBottom: 14 }}>
        <Label>اختر الطالب</Label>
        <select style={S.inputLight} value={selSt?.id || ""} onChange={e => setSelSt(data.students.find(s => s.id === Number(e.target.value)) || null)}>
          <option value="">-- اختر طالباً --</option>
          {data.students.map(s => <option key={s.id} value={s.id}>{s.name} ({s.group})</option>)}
        </select>
      </div>

      {selSt && (
        <>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 10 }}>
            <div style={{ fontWeight: 700, fontSize: 13, color: "#1A1D2E" }}>درجات: {selSt.name}</div>
            <button onClick={() => { setGradeForm({ examId: "", score: "" }); setShowGrade(true); }} style={{ ...S.btnSecondary, fontSize: 11, padding: "7px 12px", display: "flex", alignItems: "center", gap: 4 }}>
              <Icon name="plus" size={13} color="#7C6FEB" /> إدخال درجة
            </button>
          </div>
          {data.subjects.map(subj => {
            const exams = data.exams.filter(e => e.subjectId === subj.id);
            if (!exams.length) return null;
            return (
              <div key={subj.id} style={{ ...S.card, borderRight: `4px solid ${subj.color}`, padding: "12px 14px" }}>
                <div style={{ fontWeight: 700, fontSize: 13, color: subj.color, marginBottom: 8 }}>{subj.name}</div>
                {exams.map(exam => {
                  const grade = getGrade(selSt.id, exam.id);
                  const pct = grade ? Math.round((grade.score / exam.maxScore) * 100) : null;
                  const gc = pct !== null ? (pct >= 80 ? "#2DD4BF" : pct >= 60 ? "#FF8C42" : "#FF5A5F") : null;
                  return (
                    <div key={exam.id} style={{ display: "flex", alignItems: "center", justifyContent: "space-between", padding: "7px 0", borderBottom: "1px solid #F4F5FA" }}>
                      <div style={{ flex: 1 }}>
                        <div style={{ fontSize: 12, fontWeight: 600, color: "#1A1D2E" }}>{exam.name}</div>
                        <div style={{ fontSize: 10, color: "#8892A4" }}>من {exam.maxScore} · {exam.date}</div>
                      </div>
                      {grade ? (
                        <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                          <div style={{ textAlign: "center" }}>
                            <div style={{ fontWeight: 900, fontSize: 18, color: gc }}>{grade.score}</div>
                            <div style={{ fontSize: 9, color: "#8892A4" }}>{pct}%</div>
                          </div>
                          <button onClick={() => delGrade(selSt.id, exam.id)} style={{ background: "none", border: "none", cursor: "pointer" }}><Icon name="trash" size={13} color="#FF5A5F" /></button>
                        </div>
                      ) : (
                        <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                          <span style={{ fontSize: 11, color: "#C0C4D0" }}>—</span>
                          <button onClick={() => delExam(exam.id)} style={{ background: "none", border: "none", cursor: "pointer" }}><Icon name="trash" size={13} color="#FF5A5F" /></button>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            );
          })}
        </>
      )}

      <Modal show={showExam} onClose={() => setShowExam(false)} title="إضافة امتحان جديد">
        <div style={{ marginBottom: 10 }}><Label>اسم الامتحان</Label><input style={S.inputLight} value={examForm.name} onChange={e => setExamForm(p => ({ ...p, name: e.target.value }))} placeholder="مثال: شهري أول" /></div>
        <div style={{ marginBottom: 10 }}><Label>المادة</Label>
          <select style={S.inputLight} value={examForm.subjectId} onChange={e => setExamForm(p => ({ ...p, subjectId: e.target.value }))}>
            <option value="">-- اختر --</option>
            {data.subjects.map(s => <option key={s.id} value={s.id}>{s.name}</option>)}
          </select>
        </div>
        <div style={{ marginBottom: 10 }}><Label>الدرجة القصوى</Label><input style={S.inputLight} type="number" value={examForm.maxScore} onChange={e => setExamForm(p => ({ ...p, maxScore: e.target.value }))} /></div>
        <div style={{ marginBottom: 14 }}><Label>التاريخ</Label><input style={S.inputLight} type="date" value={examForm.date} onChange={e => setExamForm(p => ({ ...p, date: e.target.value }))} /></div>
        <button onClick={saveExam} style={S.btnPrimary}>إضافة الامتحان</button>
      </Modal>

      <Modal show={showGrade} onClose={() => setShowGrade(false)} title={`إدخال درجة — ${selSt?.name || ""}`}>
        <div style={{ marginBottom: 10 }}><Label>الامتحان</Label>
          <select style={S.inputLight} value={gradeForm.examId} onChange={e => setGradeForm(p => ({ ...p, examId: e.target.value }))}>
            <option value="">-- اختر امتحاناً --</option>
            {data.exams.map(e => { const sn = data.subjects.find(s => s.id === e.subjectId)?.name || ""; return <option key={e.id} value={e.id}>{sn} — {e.name} (/{e.maxScore})</option>; })}
          </select>
        </div>
        <div style={{ marginBottom: 14 }}><Label>الدرجة</Label><input style={S.inputLight} type="number" value={gradeForm.score} onChange={e => setGradeForm(p => ({ ...p, score: e.target.value }))} placeholder="أدخل الدرجة" /></div>
        <button onClick={saveGrade} style={S.btnPrimary}>حفظ الدرجة</button>
      </Modal>
    </div>
  );
};

// ─── ADMIN VIDEOS ─────────────────────────────────────────────────────────────
const AdminVideos = ({ data, setData, toast }) => {
  const [showModal, setShowModal] = useState(false);
  const [editV, setEditV] = useState(null);
  const emptyForm = { title: "", teacher: "", subjectId: "", duration: "", url: "", thumbnail: "" };
  const [form, setForm] = useState(emptyForm);

  const openAdd  = () => { setEditV(null); setForm(emptyForm); setShowModal(true); };
  const openEdit = v => { setEditV(v); setForm({ ...v, thumbnail: v.thumbnail || "", subjectId: String(v.subjectId) }); setShowModal(true); };

  const save = () => {
    if (!form.title || !form.subjectId) { toast("يرجى إدخال العنوان والمادة"); return; }
    const subj = data.subjects.find(s => s.id === Number(form.subjectId));
    const vid = { ...form, subjectId: Number(form.subjectId), subject: subj?.name || "", thumbnail: form.thumbnail || null };
    if (editV) {
      setData(d => ({ ...d, videos: d.videos.map(v => v.id === editV.id ? { ...vid, id: v.id, views: v.views } : v) }));
      toast("تم تحديث الفيديو ✓");
    } else {
      const id = Math.max(0, ...data.videos.map(v => v.id)) + 1;
      setData(d => ({ ...d, videos: [...d.videos, { ...vid, id, views: 0 }] }));
      toast("تم إضافة الفيديو ✓");
    }
    setShowModal(false);
  };

  return (
    <div>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 12 }}>
        <div style={S.sectionTitle}><Icon name="video" size={17} color="#FF8C42" /> الفيديوهات التعليمية</div>
        <button onClick={openAdd} style={{ background: "linear-gradient(135deg, #FF8C42, #FFA060)", border: "none", borderRadius: 11, padding: "7px 13px", cursor: "pointer", display: "flex", alignItems: "center", gap: 5, color: "#fff", fontSize: 12, fontWeight: 700, fontFamily: "'Cairo', sans-serif" }}>
          <Icon name="plus" size={15} color="#fff" /> فيديو
        </button>
      </div>

      {data.videos.length === 0 && <div style={{ textAlign: "center", color: "#8892A4", padding: 32 }}>لا توجد فيديوهات بعد</div>}

      {data.videos.map(v => {
        const color = subjectColor(data.subjects, v.subjectId);
        return (
          <div key={v.id} style={S.card}>
            <div style={{ display: "flex", gap: 12, marginBottom: 10 }}>
              <div style={{ width: 76, height: 52, borderRadius: 10, background: v.thumbnail ? `url(${v.thumbnail}) center/cover no-repeat` : `linear-gradient(135deg, ${color}30, ${color}60)`, display: "flex", alignItems: "center", justifyContent: "center", flexShrink: 0, position: "relative", overflow: "hidden" }}>
                <div style={{ width: 26, height: 26, borderRadius: 13, background: "rgba(255,255,255,0.9)", display: "flex", alignItems: "center", justifyContent: "center" }}>
                  <Icon name="play" size={11} color={color} />
                </div>
                <div style={{ position: "absolute", bottom: 3, right: 3, background: "rgba(0,0,0,0.65)", borderRadius: 4, padding: "1px 5px", fontSize: 9, color: "#fff" }}>{v.duration}</div>
              </div>
              <div style={{ flex: 1, minWidth: 0 }}>
                <div style={{ fontWeight: 700, fontSize: 13, color: "#1A1D2E", marginBottom: 3, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{v.title}</div>
                <div style={{ fontSize: 11, color: "#8892A4" }}>{v.teacher}</div>
                <div style={{ display: "flex", gap: 5, marginTop: 4 }}>
                  <span style={S.tag(color)}>{v.subject}</span>
                  <span style={{ fontSize: 10, color: "#8892A4" }}>👁 {v.views}</span>
                </div>
              </div>
            </div>
            <div style={{ display: "flex", gap: 7 }}>
              <button onClick={() => openEdit(v)} style={{ ...S.btnSecondary, flex: 1, fontSize: 11, padding: "7px 0", textAlign: "center" }}>تعديل</button>
              <button onClick={() => { setData(d => ({ ...d, videos: d.videos.filter(x => x.id !== v.id) })); toast("تم الحذف"); }} style={{ ...S.btnDanger, flex: 1, fontSize: 11, padding: "7px 0", textAlign: "center" }}>حذف</button>
            </div>
          </div>
        );
      })}

      <Modal show={showModal} onClose={() => setShowModal(false)} title={editV ? "تعديل الفيديو" : "إضافة فيديو"}>
        {[["title","عنوان الفيديو"],["teacher","اسم الأستاذ"],["duration","المدة (مثال: 45:22)"],["url","رابط الفيديو"]].map(([k,lbl]) => (
          <div key={k} style={{ marginBottom: 10 }}><Label>{lbl}</Label><input style={S.inputLight} value={form[k]} onChange={e => setForm(p => ({ ...p, [k]: e.target.value }))} placeholder={lbl} /></div>
        ))}
        <div style={{ marginBottom: 10 }}><Label>المادة</Label>
          <select style={S.inputLight} value={form.subjectId} onChange={e => setForm(p => ({ ...p, subjectId: e.target.value }))}>
            <option value="">-- اختر --</option>
            {data.subjects.map(s => <option key={s.id} value={s.id}>{s.name}</option>)}
          </select>
        </div>
        <div style={{ marginBottom: 14 }}><Label>رابط الصورة المصغرة (اختياري)</Label><input style={S.inputLight} value={form.thumbnail} onChange={e => setForm(p => ({ ...p, thumbnail: e.target.value }))} placeholder="https://..." /></div>
        <button onClick={save} style={S.btnPrimary}>{editV ? "حفظ التعديلات" : "إضافة الفيديو"}</button>
      </Modal>
    </div>
  );
};

// ─── ADMIN ACCOUNTS ───────────────────────────────────────────────────────────
const AdminAccounts = ({ data, setData, toast }) => {
  const [openId, setOpenId] = useState(null);
  const [editId, setEditId] = useState(null);
  const [form, setForm] = useState({ studentUsername: "", studentPassword: "", parentUsername: "", parentPassword: "" });
  const [copied, setCopied] = useState(null);
  const [showPwd, setShowPwd] = useState({});
  const [filterG, setFilterG] = useState("الكل");

  const getAcc = id => data.accounts.find(a => a.studentId === id);

  const startEdit = (st, e) => {
    e.stopPropagation();
    const acc = getAcc(st.id);
    setForm(acc ? { studentUsername: acc.studentUsername, studentPassword: acc.studentPassword, parentUsername: acc.parentUsername, parentPassword: acc.parentPassword }
                : { studentUsername: "", studentPassword: "", parentUsername: "", parentPassword: "" });
    setEditId(st.id); setOpenId(st.id);
  };

  const saveEdit = id => {
    const { studentUsername: su, studentPassword: sp, parentUsername: pu, parentPassword: pp } = form;
    if (!su || !sp || !pu || !pp) { toast("يرجى ملء جميع الحقول"); return; }
    if (su === pu) { toast("اسم مستخدم الطالب وولي الأمر يجب أن يكونا مختلفَين"); return; }
    if (su === ADMIN_CRED.username || pu === ADMIN_CRED.username) { toast("لا يمكن استخدام اسم 'admin'"); return; }
    // Check uniqueness vs other accounts
    const others = data.accounts.filter(a => a.studentId !== id);
    const taken = [...others.map(a => a.studentUsername), ...others.map(a => a.parentUsername)];
    if (taken.includes(su) || taken.includes(pu)) { toast("أحد أسماء المستخدمين مستخدم مسبقاً"); return; }
    const exists = getAcc(id);
    setData(d => ({
      ...d,
      accounts: exists ? d.accounts.map(a => a.studentId === id ? { ...a, ...form } : a)
                       : [...d.accounts, { studentId: id, ...form }]
    }));
    setEditId(null); toast("تم حفظ بيانات الدخول ✓");
  };

  const reset = id => { setData(d => ({ ...d, accounts: d.accounts.filter(a => a.studentId !== id) })); setEditId(null); toast("تم الحذف — لا يوجد حساب مخصص الآن"); };

  const cp = (text, key) => { navigator.clipboard?.writeText(text).catch(() => {}); setCopied(key); setTimeout(() => setCopied(null), 1800); toast("تم النسخ ✓"); };

  const waMsg = st => {
    const acc = getAcc(st.id);
    if (!acc) return "";
    return `مرحباً ${st.parentName} 👋\nبيانات دخول تطبيق مركز نون التعليمي:\n\n🎓 حساب ${st.name}:\nاسم المستخدم: ${acc.studentUsername}\nكلمة المرور: ${acc.studentPassword}\n\n👨‍👩‍👦 حسابك (ولي الأمر):\nاسم المستخدم: ${acc.parentUsername}\nكلمة المرور: ${acc.parentPassword}\n\nنرجو المحافظة على سرية بيانات الدخول 🔒`;
  };

  const filtered = filterG === "الكل" ? data.students : data.students.filter(s => s.group === filterG);

  const CpBtn = ({ text, id }) => (
    <button onClick={() => cp(text, id)} style={{ background: copied === id ? "#2DD4BF18" : "#F4F5FA", border: `1px solid ${copied === id ? "#2DD4BF" : "#E0E2EF"}`, borderRadius: 7, padding: "4px 9px", cursor: "pointer", display: "flex", alignItems: "center", gap: 3, fontSize: 10, color: copied === id ? "#2DD4BF" : "#8892A4", fontFamily: "'Cairo', sans-serif", flexShrink: 0 }}>
      <Icon name={copied === id ? "check" : "copy"} size={11} color={copied === id ? "#2DD4BF" : "#8892A4"} />
      {copied === id ? "تم" : "نسخ"}
    </button>
  );

  const PwdRow = ({ label, val, fieldId, editKey }) => (
    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", padding: "7px 0", borderBottom: "1px solid #F4F5FA" }}>
      <div style={{ flex: 1, minWidth: 0 }}>
        <div style={{ fontSize: 9, color: "#8892A4", marginBottom: 2 }}>{label}</div>
        {editId === openId ? (
          <input style={{ ...S.inputLight, padding: "6px 10px", fontSize: 12, fontFamily: editKey.includes("Password") ? "monospace" : "'Cairo', sans-serif" }}
            value={form[editKey]} onChange={e => setForm(p => ({ ...p, [editKey]: e.target.value }))} placeholder={label} />
        ) : (
          <div style={{ display: "flex", alignItems: "center", gap: 4 }}>
            <span style={{ fontWeight: 700, fontSize: 12, color: "#1A1D2E", fontFamily: editKey.includes("Password") ? "monospace" : "inherit", letterSpacing: editKey.includes("Password") ? 1 : 0 }}>
              {editKey.includes("Password") && !showPwd[fieldId] ? "••••••••" : val}
            </span>
            {editKey.includes("Password") && (
              <button onClick={() => setShowPwd(x => ({ ...x, [fieldId]: !x[fieldId] }))} style={{ background: "none", border: "none", cursor: "pointer", padding: 0 }}>
                <Icon name={showPwd[fieldId] ? "eyeOff" : "eye"} size={13} color="#8892A4" />
              </button>
            )}
          </div>
        )}
      </div>
      {editId !== openId && <CpBtn text={val} id={fieldId} />}
    </div>
  );

  return (
    <div>
      <div style={S.sectionTitle}><Icon name="key" size={17} color="#7C6FEB" /> حسابات الطلاب</div>

      <div style={{ background: "linear-gradient(135deg, #1A1D2E, #2E3150)", borderRadius: 18, padding: 14, marginBottom: 14 }}>
        <div style={{ color: "#fff", fontWeight: 700, fontSize: 12, marginBottom: 5 }}>🔐 إدارة بيانات الدخول</div>
        <div style={{ color: "rgba(255,255,255,0.5)", fontSize: 11, lineHeight: 1.7 }}>اضغط "تعديل" لتعيين اسم مستخدم وكلمة مرور مخصصة لكل طالب وولي أمره. بعدها انسخ رسالة واتساب وأرسلها مباشرة.</div>
        <div style={{ display: "flex", gap: 10, marginTop: 8 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 5 }}><div style={{ width: 7, height: 7, borderRadius: 4, background: "#2DD4BF" }} /><span style={{ color: "rgba(255,255,255,0.45)", fontSize: 10 }}>حساب مُعيَّن</span></div>
          <div style={{ display: "flex", alignItems: "center", gap: 5 }}><div style={{ width: 7, height: 7, borderRadius: 4, background: "#8892A4" }} /><span style={{ color: "rgba(255,255,255,0.45)", fontSize: 10 }}>لا يوجد حساب بعد</span></div>
        </div>
      </div>

      <div style={{ display: "flex", gap: 7, marginBottom: 14, overflowX: "auto", paddingBottom: 3 }}>
        {["الكل", ...data.groups].map(g => (
          <button key={g} onClick={() => setFilterG(g)} style={{ background: filterG === g ? "linear-gradient(135deg, #7C6FEB, #9B8FF5)" : "#fff", color: filterG === g ? "#fff" : "#8892A4", border: "none", borderRadius: 10, padding: "5px 13px", cursor: "pointer", fontSize: 11, fontWeight: 600, fontFamily: "'Cairo', sans-serif", whiteSpace: "nowrap", boxShadow: filterG === g ? "0 3px 12px rgba(124,111,235,0.3)" : "0 2px 8px rgba(0,0,0,0.05)" }}>
            {g}
          </button>
        ))}
      </div>

      {filtered.map(st => {
        const acc = getAcc(st.id);
        const isOpen = openId === st.id;
        const isEdit = editId === st.id;
        return (
          <div key={st.id} style={{ ...S.card, padding: 0, overflow: "hidden", marginBottom: 10 }}>
            <div onClick={() => { if (!isEdit) setOpenId(isOpen ? null : st.id); }} style={{ display: "flex", alignItems: "center", gap: 10, padding: "12px 14px", cursor: "pointer", background: isOpen ? "#F8F9FF" : "#fff" }}>
              <div style={{ position: "relative" }}>
                <div style={S.avatar("#7C6FEB", 40)}>{st.avatar}</div>
                <div style={{ position: "absolute", bottom: -1, right: -1, width: 11, height: 11, borderRadius: 6, background: acc ? "#2DD4BF" : "#C0C4D0", border: "2px solid #fff" }} />
              </div>
              <div style={{ flex: 1, minWidth: 0 }}>
                <div style={{ fontWeight: 700, fontSize: 13, color: "#1A1D2E" }}>{st.name}</div>
                <div style={{ fontSize: 10, color: "#8892A4", marginTop: 1 }}>
                  {st.parentName} · <span style={S.tag("#7C6FEB")}>{st.group}</span>
                  {acc && <span style={{ ...S.tag("#2DD4BF"), marginRight: 4 }}>مُعيَّن</span>}
                </div>
              </div>
              <div style={{ display: "flex", gap: 5, alignItems: "center" }}>
                <button onClick={e => startEdit(st, e)} style={{ background: "rgba(124,111,235,0.1)", border: "1px solid rgba(124,111,235,0.2)", borderRadius: 9, padding: "5px 9px", cursor: "pointer", color: "#7C6FEB", fontSize: 11, fontWeight: 700, fontFamily: "'Cairo', sans-serif", display: "flex", alignItems: "center", gap: 3 }}>
                  <Icon name="edit" size={11} color="#7C6FEB" /> تعديل
                </button>
                <Icon name={isOpen ? "chevLeft" : "chevLeft"} size={16} color="#C0C4D0" />
              </div>
            </div>

            {isOpen && (
              <div style={{ borderTop: "1px solid #F0F1FA", padding: "12px 14px", background: "#FAFBFF" }}>
                {!acc && !isEdit ? (
                  <div style={{ textAlign: "center", padding: "10px 0", color: "#8892A4", fontSize: 12 }}>لم يُعيَّن حساب بعد — اضغط "تعديل" لإنشاء بيانات الدخول</div>
                ) : (
                  <>
                    <div style={{ marginBottom: 12 }}>
                      <div style={{ fontSize: 11, fontWeight: 800, color: "#7C6FEB", marginBottom: 6 }}>🎓 حساب الطالب</div>
                      <div style={{ background: "#fff", borderRadius: 10, padding: "2px 10px", border: "1px solid #E8E9F5" }}>
                        <PwdRow label="اسم المستخدم" val={acc?.studentUsername || ""} fieldId={`su${st.id}`} editKey="studentUsername" />
                        <PwdRow label="كلمة المرور"  val={acc?.studentPassword || ""} fieldId={`sp${st.id}`} editKey="studentPassword" />
                      </div>
                    </div>
                    <div style={{ marginBottom: 10 }}>
                      <div style={{ fontSize: 11, fontWeight: 800, color: "#FF8C42", marginBottom: 6 }}>👨‍👩‍👦 حساب ولي الأمر ({st.parentName})</div>
                      <div style={{ background: "#fff", borderRadius: 10, padding: "2px 10px", border: "1px solid #E8E9F5" }}>
                        <PwdRow label="اسم المستخدم" val={acc?.parentUsername || ""} fieldId={`pu${st.id}`} editKey="parentUsername" />
                        <PwdRow label="كلمة المرور"  val={acc?.parentPassword || ""} fieldId={`pp${st.id}`} editKey="parentPassword" />
                      </div>
                    </div>
                  </>
                )}

                {isEdit ? (
                  <div style={{ display: "flex", gap: 7, marginTop: 6 }}>
                    <button onClick={() => saveEdit(st.id)} style={{ ...S.btnPrimary, flex: 2, padding: "10px 0" }}>حفظ ✓</button>
                    <button onClick={() => setEditId(null)} style={{ ...S.btnSecondary, flex: 1 }}>إلغاء</button>
                  </div>
                ) : acc ? (
                  <div style={{ display: "flex", gap: 7, marginTop: 6 }}>
                    <button onClick={() => { cp(waMsg(st), `wa${st.id}`); }} style={{ flex: 2, background: "linear-gradient(135deg, #25D366, #128C7E)", border: "none", borderRadius: 11, padding: "10px 0", cursor: "pointer", color: "#fff", fontWeight: 700, fontSize: 12, fontFamily: "'Cairo', sans-serif", display: "flex", alignItems: "center", justifyContent: "center", gap: 5 }}>
                      <span>💬</span> نسخ رسالة واتساب
                    </button>
                    <button onClick={() => reset(st.id)} style={{ ...S.btnDanger, flex: 1, fontSize: 11 }}>حذف</button>
                  </div>
                ) : null}
              </div>
            )}
          </div>
        );
      })}
    </div>
  );
};

// ─── ADMIN NOTIFICATIONS MODAL ────────────────────────────────────────────────
const AdminNotifModal = ({ show, onClose, data, setData, toast }) => {
  const [form, setForm] = useState({ title: "", body: "", type: "general" });
  const types = { general: "عام", exam: "امتحان", payment: "مالي", schedule: "جدول", grade: "درجات" };

  const send = () => {
    if (!form.title.trim() || !form.body.trim()) { toast("يرجى ملء العنوان والنص"); return; }
    const id = Math.max(0, ...data.notifications.map(n => n.id)) + 1;
    const today = new Date().toISOString().split("T")[0];
    setData(d => ({ ...d, notifications: [{ ...form, id, date: today, read: false }, ...d.notifications] }));
    toast("تم إرسال الإشعار ✓"); onClose();
    setForm({ title: "", body: "", type: "general" });
  };

  return (
    <Modal show={show} onClose={onClose} title="إرسال إشعار جديد">
      <div style={{ marginBottom: 10 }}><Label>عنوان الإشعار</Label><input style={S.inputLight} value={form.title} onChange={e => setForm(p => ({ ...p, title: e.target.value }))} placeholder="عنوان الإشعار" /></div>
      <div style={{ marginBottom: 10 }}><Label>نص الإشعار</Label>
        <textarea style={{ ...S.inputLight, height: 90, resize: "none" }} value={form.body} onChange={e => setForm(p => ({ ...p, body: e.target.value }))} placeholder="اكتب نص الإشعار هنا..." />
      </div>
      <div style={{ marginBottom: 16 }}><Label>النوع</Label>
        <select style={S.inputLight} value={form.type} onChange={e => setForm(p => ({ ...p, type: e.target.value }))}>
          {Object.entries(types).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
        </select>
      </div>
      <button onClick={send} style={{ ...S.btnPrimary, display: "flex", alignItems: "center", justifyContent: "center", gap: 8 }}>
        <Icon name="send" size={16} color="#fff" /> إرسال الإشعار
      </button>
    </Modal>
  );
};

// ─── ADMIN PASSWORD CHANGE ────────────────────────────────────────────────────
const AdminPasswordChange = ({ toast }) => {
  const [form, setForm] = useState({ current: "", next: "", confirm: "" });
  const [err, setErr] = useState("");
  const [ok, setOk] = useState(false);
  const [loading, setLoading] = useState(false);
  const [show, setShow] = useState(false);

  const validate = () => {
    if (!form.current)           return "أدخل كلمة المرور الحالية";
    if (form.next.length < 8)    return "كلمة المرور الجديدة 8 أحرف على الأقل";
    if (!/[A-Z]/.test(form.next)) return "يجب أن تحتوي على حرف كبير";
    if (!/[0-9]/.test(form.next)) return "يجب أن تحتوي على رقم";
    if (form.next !== form.confirm) return "كلمتا المرور غير متطابقتين";
    if (form.next === form.current) return "كلمة المرور الجديدة يجب أن تختلف عن الحالية";
    return null;
  };

  const handleChange = async () => {
    const e = validate(); if (e) { setErr(e); return; }
    setLoading(true);
    const cfg = loadAuthCfg();
    const currentHash = await hashPassword(form.current);
    if (currentHash !== cfg?.adminHash) { setErr("كلمة المرور الحالية غير صحيحة"); setLoading(false); return; }
    const newHash = await hashPassword(form.next);
    saveAuthCfg({ ...cfg, adminHash: newHash });
    addAuditEvent("password_change", cfg?.adminUsername || "admin", "admin password updated");
    setOk(true); setErr(""); setForm({ current: "", next: "", confirm: "" }); setLoading(false);
    toast("تم تغيير كلمة المرور بنجاح ✓");
    setTimeout(() => setOk(false), 3000);
  };

  if (!show) return (
    <button onClick={() => setShow(true)} style={{ ...S.btnSecondary, width: "100%", fontSize: 12, display: "flex", alignItems: "center", justifyContent: "center", gap: 6 }}>
      <Icon name="key" size={14} color="#7C6FEB" /> تغيير كلمة مرور الإدارة
    </button>
  );

  return (
    <div>
      {[["current","كلمة المرور الحالية"],["next","كلمة المرور الجديدة"],["confirm","تأكيد كلمة المرور الجديدة"]].map(([k,lbl]) => (
        <div key={k} style={{ marginBottom: 10 }}>
          <Label>{lbl}</Label>
          <input style={S.inputLight} type="password" value={form[k]} onChange={e => setForm(p => ({ ...p, [k]: e.target.value }))} placeholder="••••••••" autoComplete="new-password" />
        </div>
      ))}
      {err && <div style={{ background: "#FFF0F0", border: "1px solid #FFCCCC", borderRadius: 10, padding: "8px 12px", marginBottom: 10, fontSize: 12, color: "#FF5A5F" }}>{err}</div>}
      <div style={{ display: "flex", gap: 8 }}>
        <button onClick={handleChange} disabled={loading} style={{ ...S.btnPrimary, flex: 2, fontSize: 13, padding: "10px 0" }}>{loading ? "جاري الحفظ..." : "تغيير كلمة المرور"}</button>
        <button onClick={() => { setShow(false); setErr(""); setForm({ current: "", next: "", confirm: "" }); }} style={{ ...S.btnSecondary, flex: 1, fontSize: 12 }}>إلغاء</button>
      </div>
      <div style={{ marginTop: 14 }}>
        <div style={{ fontSize: 11, fontWeight: 700, color: "#8892A4", marginBottom: 8 }}>سجل الأحداث الأخيرة</div>
        {loadAuditLog().slice(0, 5).map((e, i) => (
          <div key={i} style={{ display: "flex", justifyContent: "space-between", fontSize: 10, color: "#8892A4", padding: "4px 0", borderBottom: "1px solid #F4F5FA" }}>
            <span>{e.type === "login_success" ? "✅ دخول ناجح" : e.type === "login_fail" ? "❌ فشل دخول" : e.type === "password_change" ? "🔑 تغيير كلمة مرور" : "⚙️ إعداد"} — {e.username}</span>
            <span>{new Date(e.ts).toLocaleDateString("ar-IQ")}</span>
          </div>
        ))}
      </div>
    </div>
  );
};

// ─── ADMIN SETTINGS ───────────────────────────────────────────────────────────
const AdminSettings = ({ data, setData, toast }) => {
  const [cfg, setCfg] = useState(data.centerSettings);
  const [newGroup, setNewGroup] = useState("");
  const [newSubj, setNewSubj] = useState({ name: "", color: "#7C6FEB" });
  const [showSubjM, setShowSubjM] = useState(false);

  const saveCfg = () => { setData(d => ({ ...d, centerSettings: cfg })); toast("تم حفظ الإعدادات ✓"); };
  const addGroup = () => {
    const g = newGroup.trim().toUpperCase();
    if (!g) return;
    if (data.groups.includes(g)) { toast("المجموعة موجودة مسبقاً"); return; }
    setData(d => ({ ...d, groups: [...d.groups, g] })); setNewGroup(""); toast("تمت إضافة المجموعة ✓");
  };
  const addSubj = () => {
    if (!newSubj.name.trim()) return;
    const id = Math.max(0, ...data.subjects.map(s => s.id)) + 1;
    setData(d => ({ ...d, subjects: [...d.subjects, { ...newSubj, id }] }));
    setNewSubj({ name: "", color: "#7C6FEB" }); setShowSubjM(false); toast("تمت إضافة المادة ✓");
  };

  const Sec = ({ title, icon, color, children }) => (
    <div style={{ ...S.card, marginBottom: 14 }}>
      <div style={{ fontWeight: 700, fontSize: 14, color: "#1A1D2E", marginBottom: 12, display: "flex", alignItems: "center", gap: 7 }}>
        <div style={S.avatar(color, 30)}><Icon name={icon} size={13} color="#fff" /></div>{title}
      </div>
      {children}
    </div>
  );

  return (
    <div>
      <div style={S.sectionTitle}><Icon name="settings" size={17} color="#8892A4" /> إعدادات المركز</div>

      <Sec title="معلومات المركز" icon="home" color="#7C6FEB">
        <div style={{ marginBottom: 10 }}><Label>اسم المركز</Label><input style={S.inputLight} value={cfg.name} onChange={e => setCfg(p => ({ ...p, name: e.target.value }))} /></div>
        <div style={{ marginBottom: 12 }}><Label>الشعار التعريفي</Label><input style={S.inputLight} value={cfg.slogan} onChange={e => setCfg(p => ({ ...p, slogan: e.target.value }))} /></div>
        <button onClick={saveCfg} style={S.btnPrimary}>حفظ الإعدادات</button>
      </Sec>

      <Sec title="المجموعات الدراسية" icon="users" color="#FF8C42">
        <div style={{ display: "flex", flexWrap: "wrap", gap: 7, marginBottom: 10 }}>
          {data.groups.map(g => (
            <div key={g} style={{ display: "flex", alignItems: "center", gap: 5, background: "#F4F5FA", borderRadius: 9, padding: "5px 11px" }}>
              <span style={{ fontWeight: 700, fontSize: 12, color: "#1A1D2E" }}>{g}</span>
              <button onClick={() => { setData(d => ({ ...d, groups: d.groups.filter(x => x !== g) })); toast("تم حذف المجموعة"); }} style={{ background: "none", border: "none", cursor: "pointer", padding: 0, display: "flex" }}>
                <Icon name="x" size={12} color="#FF5A5F" />
              </button>
            </div>
          ))}
        </div>
        <div style={{ display: "flex", gap: 7 }}>
          <input style={{ ...S.inputLight, flex: 1 }} value={newGroup} onChange={e => setNewGroup(e.target.value)} placeholder="اسم المجموعة الجديدة" onKeyDown={e => e.key === "Enter" && addGroup()} />
          <button onClick={addGroup} style={{ background: "linear-gradient(135deg, #FF8C42, #FFA060)", border: "none", borderRadius: 11, padding: "0 14px", cursor: "pointer" }}>
            <Icon name="plus" size={17} color="#fff" />
          </button>
        </div>
      </Sec>

      <Sec title="أمان الإدارة" icon="key" color="#FF5A5F">
        <AdminPasswordChange toast={toast} />
      </Sec>

      <Sec title="المواد الدراسية" icon="book" color="#2DD4BF">
        {data.subjects.map(s => (
          <div key={s.id} style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 7 }}>
            <div style={{ display: "flex", alignItems: "center", gap: 7 }}>
              <div style={{ width: 10, height: 10, borderRadius: 3, background: s.color }} />
              <span style={{ fontSize: 12, fontWeight: 600, color: "#1A1D2E" }}>{s.name}</span>
            </div>
            <button onClick={() => { setData(d => ({ ...d, subjects: d.subjects.filter(x => x.id !== s.id) })); toast("تم الحذف"); }} style={{ background: "none", border: "none", cursor: "pointer" }}>
              <Icon name="trash" size={13} color="#FF5A5F" />
            </button>
          </div>
        ))}
        <button onClick={() => setShowSubjM(true)} style={{ ...S.btnSecondary, width: "100%", marginTop: 6, display: "flex", alignItems: "center", justifyContent: "center", gap: 5, fontSize: 12 }}>
          <Icon name="plus" size={13} color="#7C6FEB" /> إضافة مادة
        </button>
      </Sec>

      <Modal show={showSubjM} onClose={() => setShowSubjM(false)} title="إضافة مادة دراسية">
        <div style={{ marginBottom: 10 }}><Label>اسم المادة</Label><input style={S.inputLight} value={newSubj.name} onChange={e => setNewSubj(p => ({ ...p, name: e.target.value }))} placeholder="مثال: الفيزياء" /></div>
        <div style={{ marginBottom: 16 }}><Label>لون المادة</Label>
          <div style={{ display: "flex", gap: 10, alignItems: "center" }}>
            <input type="color" value={newSubj.color} onChange={e => setNewSubj(p => ({ ...p, color: e.target.value }))} style={{ width: 42, height: 42, borderRadius: 10, border: "none", cursor: "pointer", padding: 3 }} />
            <input style={{ ...S.inputLight, flex: 1 }} value={newSubj.color} onChange={e => setNewSubj(p => ({ ...p, color: e.target.value }))} />
          </div>
        </div>
        <button onClick={addSubj} style={S.btnPrimary}>إضافة المادة</button>
      </Modal>
    </div>
  );
};

// ─── STUDENT DASHBOARD ────────────────────────────────────────────────────────
const StudentDashboard = ({ data, user, onLogout }) => {
  const [tab, setTab] = useState("home");
  const student = data.students.find(s => s.id === user.studentId) || data.students[0];
  const unread = data.notifications.filter(n => !n.read).length;
  const colors = Object.fromEntries(data.subjects.map(s => [s.id, s.color]));

  const navItems = [
    { key: "home",          icon: "home",     label: "الرئيسية"  },
    { key: "grades",        icon: "chart",    label: "درجاتي"    },
    { key: "schedule",      icon: "calendar", label: "جدولي"     },
    { key: "videos",        icon: "video",    label: "الدروس"    },
    { key: "notifications", icon: "bell",     label: "إشعارات", badge: unread },
  ];

  return (
    <div style={{ minHeight: "100vh", background: "#F4F5FA" }}>
      <div style={S.header}>
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <div style={S.avatar("#7C6FEB", 38)}>{student?.avatar || "ط"}</div>
          <div>
            <div style={{ color: "#fff", fontWeight: 800, fontSize: 13 }}>{student?.name || user.name}</div>
            <div style={{ color: "#8892A4", fontSize: 10 }}>طالب · {student?.group}</div>
          </div>
        </div>
        <div style={{ display: "flex", gap: 7 }}>
          <HeaderBtn icon="bell" badge={unread} onClick={() => setTab("notifications")} />
          <HeaderBtn icon="logout" color="#FF5A5F" bg="rgba(255,90,95,0.15)" onClick={onLogout} />
        </div>
      </div>
      <div style={S.pageContent}>
        {tab === "home"          && <StudentHome      data={data} student={student} colors={colors} />}
        {tab === "grades"        && <GradesView       data={data} student={student} pageTitle="درجاتي" />}
        {tab === "schedule"      && <ScheduleView     data={data} student={student} />}
        {tab === "videos"        && <VideosView       data={data} colors={colors} />}
        {tab === "notifications" && <NotificationsView data={data} setData={d => {}} />}
      </div>
      <BottomNav items={navItems} active={tab} onSelect={setTab} activeColor="#7C6FEB" />
    </div>
  );
};

const StudentHome = ({ data, student, colors }) => {
  const myGrades = data.grades.filter(g => g.studentId === student?.id);
  const avg = myGrades.length
    ? Math.round(myGrades.reduce((s, g) => { const e = data.exams.find(x => x.id === g.examId); return s + (g.score / (e?.maxScore || 100)) * 100; }, 0) / myGrades.length)
    : 0;
  const pct = student && student.fees > 0 ? (student.paid / student.fees) * 100 : 0;
  const sc = pct >= 100 ? "#2DD4BF" : pct >= 50 ? "#FF8C42" : "#FF5A5F";

  return (
    <div>
      <div style={{ background: "linear-gradient(135deg, #7C6FEB, #9B8FF5)", borderRadius: 22, padding: 18, marginBottom: 14, position: "relative", overflow: "hidden" }}>
        <div style={{ position: "absolute", top: -35, left: -35, width: 130, height: 130, borderRadius: "50%", background: "rgba(255,255,255,0.08)" }} />
        <div style={{ fontSize: 11, color: "rgba(255,255,255,0.55)", marginBottom: 3 }}>أهلاً بك 🌟</div>
        <div style={{ color: "#fff", fontWeight: 900, fontSize: 17, marginBottom: 2 }}>{student?.name}</div>
        <div style={{ color: "rgba(255,255,255,0.55)", fontSize: 11 }}>مجموعة {student?.group}</div>
        <div style={{ display: "flex", gap: 18, marginTop: 12 }}>
          <div><div style={{ color: "#fff", fontWeight: 900, fontSize: 22 }}>{avg}%</div><div style={{ color: "rgba(255,255,255,0.5)", fontSize: 10 }}>متوسط درجاتي</div></div>
          <div style={{ width: 1, background: "rgba(255,255,255,0.2)" }} />
          <div><div style={{ color: "#fff", fontWeight: 900, fontSize: 22 }}>{myGrades.length}</div><div style={{ color: "rgba(255,255,255,0.5)", fontSize: 10 }}>نتيجة مدخلة</div></div>
        </div>
      </div>

      <div style={{ ...S.card, borderRight: `4px solid ${sc}`, marginBottom: 14 }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 6 }}>
          <div style={{ fontWeight: 700, fontSize: 13, color: "#1A1D2E" }}>حالة الأقساط</div>
          <span style={S.badge(sc)}>{pct >= 100 ? "مكتمل ✓" : `${Math.round(pct)}%`}</span>
        </div>
        <ProgressBar value={student?.paid || 0} max={student?.fees || 1} color={sc} />
        <div style={{ display: "flex", justifyContent: "space-between", marginTop: 5, fontSize: 11, color: "#8892A4" }}>
          <span>مدفوع: {student?.paid?.toLocaleString()} د.ع</span>
          <span>الإجمالي: {student?.fees?.toLocaleString()} د.ع</span>
        </div>
      </div>

      <div style={S.sectionTitle}><Icon name="calendar" size={16} color="#FF8C42" /> جدول اليوم</div>
      {data.schedule.filter(s => s.group === student?.group).slice(0, 3).map(s => (
        <div key={s.id} style={{ ...S.card, display: "flex", gap: 10, alignItems: "center", padding: "12px 14px" }}>
          <div style={{ width: 3, height: 38, borderRadius: 3, background: "linear-gradient(180deg,#7C6FEB,#9B8FF5)", flexShrink: 0 }} />
          <div style={{ flex: 1 }}>
            <div style={{ fontWeight: 700, fontSize: 12, color: "#1A1D2E" }}>{s.subject}</div>
            <div style={{ fontSize: 10, color: "#8892A4" }}>{s.teacher} · {s.room}</div>
          </div>
          <span style={S.tag("#7C6FEB")}>{s.time}</span>
        </div>
      ))}
    </div>
  );
};

// ─── GRADES VIEW (shared by student & parent) ─────────────────────────────────
const GradesView = ({ data, student, pageTitle }) => {
  const getGrade = eid => data.grades.find(g => g.studentId === student?.id && g.examId === eid);
  return (
    <div>
      <div style={S.sectionTitle}><Icon name="chart" size={17} color="#7C6FEB" /> {pageTitle || `درجات ${student?.name || ""}`}</div>
      {data.subjects.map(subj => {
        const exams = data.exams.filter(e => e.subjectId === subj.id);
        if (!exams.length) return null;
        const grades = exams.map(e => getGrade(e.id)).filter(Boolean);
        const avg = grades.length ? Math.round(grades.reduce((s, g) => { const e = data.exams.find(x => x.id === g.examId); return s + (g.score / (e?.maxScore || 100)) * 100; }, 0) / grades.length) : null;
        return (
          <div key={subj.id} style={{ ...S.card, borderRight: `4px solid ${subj.color}` }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 10 }}>
              <div style={{ fontWeight: 800, fontSize: 14, color: "#1A1D2E" }}>{subj.name}</div>
              {avg !== null && <span style={S.badge(avg >= 80 ? "#2DD4BF" : avg >= 60 ? "#FF8C42" : "#FF5A5F")}>{avg}%</span>}
            </div>
            {exams.map(exam => {
              const grade = getGrade(exam.id);
              const pct = grade ? Math.round((grade.score / exam.maxScore) * 100) : null;
              return (
                <div key={exam.id} style={{ display: "flex", justifyContent: "space-between", alignItems: "center", padding: "7px 0", borderBottom: "1px solid #F4F5FA" }}>
                  <div>
                    <div style={{ fontSize: 12, fontWeight: 600, color: "#1A1D2E" }}>{exam.name}</div>
                    <div style={{ fontSize: 10, color: "#8892A4" }}>من {exam.maxScore} · {exam.date}</div>
                  </div>
                  {grade ? (
                    <div style={{ textAlign: "center" }}>
                      <div style={{ fontWeight: 900, fontSize: 20, color: pct >= 80 ? "#2DD4BF" : pct >= 60 ? "#FF8C42" : "#FF5A5F" }}>{grade.score}</div>
                      <div style={{ fontSize: 9, color: "#8892A4" }}>{pct}%</div>
                    </div>
                  ) : <span style={{ fontSize: 11, color: "#C0C4D0" }}>—</span>}
                </div>
              );
            })}
          </div>
        );
      })}
      {data.subjects.every(s => !data.exams.some(e => e.subjectId === s.id)) && (
        <div style={{ textAlign: "center", color: "#8892A4", padding: 32 }}>لا توجد امتحانات مضافة بعد</div>
      )}
    </div>
  );
};

// ─── SCHEDULE VIEW ────────────────────────────────────────────────────────────
const ScheduleView = ({ data, student }) => {
  const days = ["الأحد", "الاثنين", "الثلاثاء", "الأربعاء", "الخميس"];
  const mine = data.schedule.filter(s => s.group === student?.group);
  return (
    <div>
      <div style={S.sectionTitle}><Icon name="calendar" size={17} color="#FF8C42" /> جدولي الأسبوعي · {student?.group}</div>
      {days.map(day => {
        const cls = mine.filter(s => s.day === day);
        if (!cls.length) return null;
        return (
          <div key={day} style={{ marginBottom: 14 }}>
            <div style={{ fontSize: 12, fontWeight: 700, color: "#8892A4", marginBottom: 7, display: "flex", alignItems: "center", gap: 5 }}>
              <div style={{ width: 5, height: 5, borderRadius: 3, background: "#FF8C42" }} />{day}
            </div>
            {cls.map(c => (
              <div key={c.id} style={{ ...S.card, display: "flex", gap: 10, alignItems: "center", padding: "11px 13px" }}>
                <div style={{ background: "linear-gradient(135deg,#FF8C42,#FFA060)", borderRadius: 10, padding: "7px 9px", textAlign: "center", minWidth: 52, flexShrink: 0 }}>
                  <div style={{ color: "#fff", fontSize: 10, fontWeight: 700, lineHeight: 1.3 }}>{c.time.split(" - ")[0]}</div>
                </div>
                <div style={{ flex: 1 }}>
                  <div style={{ fontWeight: 700, fontSize: 13, color: "#1A1D2E" }}>{c.subject}</div>
                  <div style={{ fontSize: 10, color: "#8892A4", marginTop: 1 }}>{c.teacher} · {c.room}</div>
                </div>
              </div>
            ))}
          </div>
        );
      })}
      {!mine.length && <div style={{ textAlign: "center", color: "#8892A4", padding: 32 }}>لا يوجد جدول لمجموعتك بعد</div>}
    </div>
  );
};

// ─── VIDEOS VIEW ──────────────────────────────────────────────────────────────
const VideosView = ({ data, colors }) => (
  <div>
    <div style={S.sectionTitle}><Icon name="video" size={17} color="#FF8C42" /> الدروس المسجلة</div>
    {data.videos.length === 0 && <div style={{ textAlign: "center", color: "#8892A4", padding: 32 }}>لا توجد فيديوهات بعد</div>}
    {data.videos.map(v => {
      const color = colors[v.subjectId] || "#7C6FEB";
      const subj = data.subjects.find(s => s.id === v.subjectId);
      return (
        <div key={v.id} style={S.card}>
          <div style={{ width: "100%", height: 130, borderRadius: 12, background: v.thumbnail ? `url(${v.thumbnail}) center/cover no-repeat` : `linear-gradient(135deg,${color}22,${color}55)`, display: "flex", alignItems: "center", justifyContent: "center", marginBottom: 10, position: "relative", overflow: "hidden" }}>
            <div style={{ width: 48, height: 48, borderRadius: 24, background: "rgba(255,255,255,0.92)", display: "flex", alignItems: "center", justifyContent: "center", boxShadow: `0 6px 20px ${color}44` }}>
              <Icon name="play" size={20} color={color} />
            </div>
            <div style={{ position: "absolute", bottom: 8, left: 8, background: "rgba(0,0,0,0.7)", borderRadius: 6, padding: "3px 7px", fontSize: 11, color: "#fff", fontWeight: 600 }}>{v.duration}</div>
            {subj && <div style={{ position: "absolute", top: 8, right: 8 }}><span style={S.tag(color)}>{subj.name}</span></div>}
          </div>
          <div style={{ fontWeight: 700, fontSize: 13, color: "#1A1D2E", marginBottom: 3 }}>{v.title}</div>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
            <div style={{ fontSize: 11, color: "#8892A4" }}>{v.teacher}</div>
            <div style={{ fontSize: 11, color: "#8892A4" }}>👁 {v.views}</div>
          </div>
        </div>
      );
    })}
  </div>
);

// ─── NOTIFICATIONS VIEW ───────────────────────────────────────────────────────
const NotificationsView = ({ data, setData }) => {
  const typeColor = { exam: "#7C6FEB", payment: "#FF5A5F", schedule: "#FF8C42", grade: "#2DD4BF", general: "#8892A4" };
  const typeIcon  = { exam: "star",    payment: "dollar",   schedule: "calendar", grade: "chart",   general: "bell"    };
  const typeLabel = { exam: "امتحان",  payment: "مالي",     schedule: "جدول",     grade: "درجات",   general: "عام"     };

  const markRead = id => setData && setData(d => ({ ...d, notifications: d.notifications.map(n => n.id === id ? { ...n, read: true } : n) }));

  return (
    <div>
      <div style={S.sectionTitle}><Icon name="bell" size={17} color="#FF5A5F" /> الإشعارات</div>
      {data.notifications.length === 0 && <div style={{ textAlign: "center", color: "#8892A4", padding: 32 }}>لا توجد إشعارات</div>}
      {data.notifications.map(n => {
        const color = typeColor[n.type] || "#8892A4";
        return (
          <div key={n.id} onClick={() => markRead(n.id)} style={{ ...S.card, borderRight: `4px solid ${color}`, opacity: n.read ? 0.72 : 1, cursor: "pointer" }}>
            <div style={{ display: "flex", gap: 9, marginBottom: 5 }}>
              <div style={S.avatar(color, 34)}><Icon name={typeIcon[n.type] || "bell"} size={14} color="#fff" /></div>
              <div style={{ flex: 1 }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                  <div style={{ fontWeight: 700, fontSize: 13, color: "#1A1D2E" }}>{n.title}</div>
                  {!n.read && <div style={{ width: 7, height: 7, borderRadius: 4, background: "#FF5A5F", flexShrink: 0 }} />}
                </div>
                <div style={{ fontSize: 10, color: "#8892A4", marginTop: 1 }}>{n.date} · <span style={S.tag(color)}>{typeLabel[n.type] || "عام"}</span></div>
              </div>
            </div>
            <div style={{ fontSize: 12, color: "#8892A4", lineHeight: 1.65, marginRight: 43 }}>{n.body}</div>
          </div>
        );
      })}
    </div>
  );
};

// ─── PARENT DASHBOARD ─────────────────────────────────────────────────────────
const ParentDashboard = ({ data, setData, user, onLogout }) => {
  const [tab, setTab] = useState("home");
  const child = data.students.find(s => s.id === user.studentId) || data.students[0];
  const unread = data.notifications.filter(n => !n.read).length;
  const colors = Object.fromEntries(data.subjects.map(s => [s.id, s.color]));

  const navItems = [
    { key: "home",          icon: "home",   label: "الرئيسية" },
    { key: "grades",        icon: "chart",  label: "الدرجات"  },
    { key: "payments",      icon: "dollar", label: "الأقساط"  },
    { key: "notifications", icon: "bell",   label: "إشعارات", badge: unread },
  ];

  return (
    <div style={{ minHeight: "100vh", background: "#F4F5FA" }}>
      <div style={S.header}>
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <div style={S.avatar("#FF8C42", 38)}>{child?.parentName?.[0] || "و"}</div>
          <div>
            <div style={{ color: "#fff", fontWeight: 800, fontSize: 13 }}>{user.name}</div>
            <div style={{ color: "#8892A4", fontSize: 10 }}>ولي أمر · {child?.name}</div>
          </div>
        </div>
        <div style={{ display: "flex", gap: 7 }}>
          <HeaderBtn icon="bell" badge={unread} onClick={() => setTab("notifications")} />
          <HeaderBtn icon="logout" color="#FF5A5F" bg="rgba(255,90,95,0.15)" onClick={onLogout} />
        </div>
      </div>
      <div style={S.pageContent}>
        {tab === "home"          && <ParentHome        data={data} child={child} />}
        {tab === "grades"        && <GradesView        data={data} student={child} pageTitle={`درجات ${child?.name || ""}`} />}
        {tab === "payments"      && <ParentPayments    child={child} />}
        {tab === "notifications" && <NotificationsView data={data} setData={setData} />}
      </div>
      <BottomNav items={navItems} active={tab} onSelect={setTab} activeColor="#FF8C42" />
    </div>
  );
};

const ParentHome = ({ data, child }) => {
  const myGrades = data.grades.filter(g => g.studentId === child?.id);
  const avg = myGrades.length
    ? Math.round(myGrades.reduce((s, g) => { const e = data.exams.find(x => x.id === g.examId); return s + (g.score / (e?.maxScore || 100)) * 100; }, 0) / myGrades.length)
    : 0;
  const pct = child && child.fees > 0 ? (child.paid / child.fees) * 100 : 0;
  const sc = pct >= 100 ? "#2DD4BF" : pct >= 50 ? "#FF8C42" : "#FF5A5F";
  const unread = data.notifications.filter(n => !n.read).length;

  return (
    <div>
      <div style={{ background: "linear-gradient(135deg, #FF8C42, #FFA060)", borderRadius: 22, padding: 18, marginBottom: 14, position: "relative", overflow: "hidden" }}>
        <div style={{ position: "absolute", top: -35, right: -35, width: 130, height: 130, borderRadius: "50%", background: "rgba(255,255,255,0.1)" }} />
        <div style={{ fontSize: 11, color: "rgba(255,255,255,0.6)", marginBottom: 2 }}>متابعة أداء</div>
        <div style={{ color: "#fff", fontWeight: 900, fontSize: 18, marginBottom: 1 }}>{child?.name}</div>
        <div style={{ color: "rgba(255,255,255,0.65)", fontSize: 11 }}>مجموعة {child?.group}</div>
        <div style={{ display: "flex", gap: 18, marginTop: 12 }}>
          <div><div style={{ color: "#fff", fontWeight: 900, fontSize: 24 }}>{avg}%</div><div style={{ color: "rgba(255,255,255,0.55)", fontSize: 10 }}>متوسط الدرجات</div></div>
          <div style={{ width: 1, background: "rgba(255,255,255,0.3)" }} />
          <div><div style={{ color: "#fff", fontWeight: 900, fontSize: 24 }}>{Math.round(pct)}%</div><div style={{ color: "rgba(255,255,255,0.55)", fontSize: 10 }}>نسبة السداد</div></div>
        </div>
      </div>

      <div style={{ display: "flex", gap: 8, marginBottom: 14 }}>
        <StatCard label="الاختبارات"      value={data.exams.length}   color="#7C6FEB" icon="star"  />
        <StatCard label="نتائج مدخلة"     value={myGrades.length}     color="#2DD4BF" icon="check" />
        <StatCard label="إشعارات جديدة"   value={unread}              color="#FF5A5F" icon="bell"  />
      </div>

      <div style={{ ...S.card, borderRight: `4px solid ${sc}`, marginBottom: 14 }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 8 }}>
          <div style={{ fontWeight: 700, fontSize: 13, color: "#1A1D2E" }}>حالة الأقساط</div>
          <span style={S.badge(sc)}>{pct >= 100 ? "مكتمل ✓" : `${Math.round(pct)}% مسدّد`}</span>
        </div>
        <ProgressBar value={child?.paid || 0} max={child?.fees || 1} color={sc} />
        <div style={{ display: "flex", justifyContent: "space-between", marginTop: 5, fontSize: 11, color: "#8892A4" }}>
          <span>مدفوع: {child?.paid?.toLocaleString()} د.ع</span>
          <span>المتبقي: {((child?.fees || 0) - (child?.paid || 0)).toLocaleString()} د.ع</span>
        </div>
      </div>

      <div style={S.sectionTitle}><Icon name="bell" size={16} color="#FF5A5F" /> أحدث الإشعارات</div>
      {data.notifications.slice(0, 2).map(n => (
        <div key={n.id} style={{ ...S.card, display: "flex", gap: 9, alignItems: "flex-start", padding: "12px 14px" }}>
          <div style={{ width: 7, height: 7, borderRadius: 4, background: n.read ? "#E0E2EF" : "#FF5A5F", marginTop: 4, flexShrink: 0 }} />
          <div>
            <div style={{ fontWeight: 700, fontSize: 12, color: "#1A1D2E" }}>{n.title}</div>
            <div style={{ fontSize: 11, color: "#8892A4", marginTop: 2, lineHeight: 1.5 }}>
              {n.body.length > 65 ? n.body.slice(0, 65) + "…" : n.body}
            </div>
          </div>
        </div>
      ))}
    </div>
  );
};

// ─── PARENT PAYMENTS ──────────────────────────────────────────────────────────
const ParentPayments = ({ child }) => {
  if (!child) return <div style={{ textAlign: "center", color: "#8892A4", padding: 32 }}>لا توجد بيانات</div>;
  const pct = child.fees > 0 ? (child.paid / child.fees) * 100 : 0;
  const remaining = child.fees - child.paid;

  // Dynamic installments based on actual paid amount vs fees
  const inst1 = child.fees * 0.33;
  const inst2 = child.fees * 0.33;
  const inst3 = child.fees - inst1 - inst2;
  const installments = [
    { label: "القسط الأول",  amount: inst1, paid: child.paid >= inst1 },
    { label: "القسط الثاني", amount: inst2, paid: child.paid >= inst1 + inst2 },
    { label: "القسط الثالث", amount: inst3, paid: child.paid >= child.fees },
  ];

  return (
    <div>
      <div style={S.sectionTitle}><Icon name="dollar" size={17} color="#2DD4BF" /> تفاصيل الأقساط</div>
      <div style={{ background: "linear-gradient(135deg,#1A1D2E,#2E3150)", borderRadius: 22, padding: 18, marginBottom: 14 }}>
        <div style={{ color: "rgba(255,255,255,0.45)", fontSize: 11, marginBottom: 3 }}>إجمالي الرسوم</div>
        <div style={{ color: "#fff", fontWeight: 900, fontSize: 26 }}>{child.fees.toLocaleString()} <span style={{ fontSize: 13 }}>د.ع</span></div>
        <div style={{ marginTop: 12 }}>
          <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 5 }}>
            <span style={{ color: "rgba(255,255,255,0.45)", fontSize: 11 }}>المدفوع: {child.paid.toLocaleString()} د.ع</span>
            <span style={{ color: pct >= 100 ? "#2DD4BF" : "#FF8C42", fontWeight: 700, fontSize: 13 }}>{Math.round(pct)}%</span>
          </div>
          <div style={{ background: "rgba(255,255,255,0.1)", borderRadius: 8, height: 7 }}>
            <div style={{ width: `${Math.min(pct, 100)}%`, height: "100%", background: "linear-gradient(90deg,#2DD4BF,#20B2AA)", borderRadius: 8 }} />
          </div>
          {remaining > 0 && <div style={{ color: "rgba(255,255,255,0.35)", fontSize: 10, marginTop: 5 }}>المتبقي: {remaining.toLocaleString()} د.ع</div>}
        </div>
      </div>

      {installments.map((inst, i) => (
        <div key={i} style={{ ...S.card, display: "flex", alignItems: "center", gap: 12 }}>
          <div style={{ width: 38, height: 38, borderRadius: 11, background: inst.paid ? "linear-gradient(135deg,#2DD4BF,#20B2AA)" : "#F4F5FA", display: "flex", alignItems: "center", justifyContent: "center", flexShrink: 0 }}>
            <Icon name={inst.paid ? "check" : "dollar"} size={16} color={inst.paid ? "#fff" : "#8892A4"} />
          </div>
          <div style={{ flex: 1 }}>
            <div style={{ fontWeight: 700, fontSize: 13, color: "#1A1D2E" }}>{inst.label}</div>
            <div style={{ fontSize: 11, color: "#8892A4" }}>{Math.round(inst.amount).toLocaleString()} د.ع</div>
          </div>
          <span style={S.badge(inst.paid ? "#2DD4BF" : "#C0C4D0")}>{inst.paid ? "مسدّد ✓" : "معلّق"}</span>
        </div>
      ))}
    </div>
  );
};

// ─── MAIN APP ─────────────────────────────────────────────────────────────────
export default function App() {
  const [user, setUser]     = useState(null);
  const [data, setData]     = useState(INITIAL_DATA);
  const [toast, setToast]   = useState("");
  const [authReady, setAuthReady] = useState(false);
  const [needsSetup, setNeedsSetup] = useState(false);

  // On mount: check if admin exists, restore session
  useEffect(() => {
    const cfg = loadAuthCfg();
    if (!cfg) { setNeedsSetup(true); setAuthReady(true); return; }
    const session = loadSession();
    if (session) { setUser(session.payload); }
    setAuthReady(true);
  }, []);

  // Auto-logout on session expiry
  useEffect(() => {
    if (!user) return;
    const session = loadSession();
    if (!session) return;
    const remaining = session.expiresAt - Date.now();
    if (remaining <= 0) { handleLogout(); return; }
    const t = setTimeout(() => {
      clearSession();
      setUser(null);
      setToast("انتهت جلستك. يرجى تسجيل الدخول مجدداً.");
    }, remaining);
    return () => clearTimeout(t);
  }, [user]);

  const showToast    = msg => setToast(msg);
  const handleLogin  = (u, token) => setUser(u);
  const handleLogout = () => { clearSession(); addAuditEvent("logout", user?.username || "?"); setUser(null); };

  if (!authReady) return (
    <div style={{ ...S.mobileFrame, background: "#1A1D2E", display: "flex", alignItems: "center", justifyContent: "center" }}>
      <div style={{ textAlign: "center" }}>
        <div style={{ width: 56, height: 56, borderRadius: 16, background: "linear-gradient(135deg,#FF5A5F,#FF8C42)", display: "flex", alignItems: "center", justifyContent: "center", margin: "0 auto 12px" }}>
          <span style={{ fontSize: 26, fontWeight: 900, color: "#fff" }}>ن</span>
        </div>
        <div style={{ color: "rgba(255,255,255,0.4)", fontSize: 12 }}>جاري التحميل...</div>
      </div>
    </div>
  );

  return (
    <>
      <link href="https://fonts.googleapis.com/css2?family=Cairo:wght@400;600;700;800;900&display=swap" rel="stylesheet" />
      <Toast msg={toast} onClose={() => setToast("")} />
      <div style={S.mobileFrame}>
        {needsSetup && !loadAuthCfg() && <FirstTimeSetup onDone={() => setNeedsSetup(false)} />}
        {!needsSetup && !user && <LoginScreen onLogin={handleLogin} data={data} />}
        {user?.role === "admin"   && <AdminDashboard  data={data} setData={setData}   user={user} onLogout={handleLogout} toast={showToast} />}
        {user?.role === "student" && <StudentDashboard data={data} setData={setData}   user={user} onLogout={handleLogout} />}
        {user?.role === "parent"  && <ParentDashboard  data={data} setData={setData}   user={user} onLogout={handleLogout} />}
      </div>
      <Analytics />
    </>
  );
}
