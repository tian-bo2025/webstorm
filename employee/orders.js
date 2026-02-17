(function () {
    const allowedRoles = ['employee', 'admin', 'super_admin'];
    let goToSection = null;

    function t(key, fallback) {
        return window.appI18n ? appI18n.translateKey(key, fallback || '') : (fallback || '');
    }

    function translateServerMessage(msg) {
        const text = String(msg || '').trim();
        if (!text) return '';
        const isEn = window.appI18n && appI18n.getLanguage && appI18n.getLanguage() === 'en';
        if (!isEn) return text;
        const map = {
            '缺少管理员': 'commuteErrMissingAdmin',
            '日期不合法': 'commuteErrInvalidDate',
            '时间不完整': 'commuteErrIncompleteTime',
            '时间不合法': 'commuteErrInvalidTime',
            '原因不能为空': 'commuteErrReasonEmpty',
            '权限不足': 'empOrdersMsgNoAccess',
            '未登录': 'empOrdersMsgNoAccess'
        };
        const key = map[text];
        return key ? t(key, text) : text;
    }

    function initThemeToggle() {
        const btn = document.getElementById('themeToggleBtn');
        if (!btn) return () => {};
        const key = 'appTheme';
        const getTheme = () => {
            try { return localStorage.getItem(key) || 'light'; } catch { return 'light'; }
        };
        const updateThemeButton = (theme) => {
            const nextLabel = theme === 'dark'
                ? t('themeToggleOff', '浅色模式')
                : t('themeToggleOn', '深色模式');
            btn.textContent = nextLabel;
            btn.classList.toggle('active', theme === 'dark');
        };
        const setTheme = (theme) => {
            document.documentElement.dataset.theme = theme;
            try { localStorage.setItem(key, theme); } catch {}
            updateThemeButton(theme);
        };
        btn.addEventListener('click', () => {
            const next = getTheme() === 'dark' ? 'light' : 'dark';
            setTheme(next);
        });
        setTheme(getTheme());
        return () => updateThemeButton(getTheme());
    }

    function escapeHtml(text) {
        if (!text) return '';
        return String(text)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;');
    }

    function formatPrice(value) {
        const num = Number(value);
        return Number.isFinite(num) ? `￥${num.toFixed(2)}` : '-';
    }

    function formatDisplayDatetime(value) {
        if (!value) return '-';
        if (value === 'none') return t('notSetLabel', '未填写');
        return String(value).replace('T', ' ').replace('Z', '');
    }

    function toDatetimeLocal(value) {
        if (!value) return '';
        let normalized = String(value).replace('Z', '');
        if (normalized.includes(' ')) normalized = normalized.replace(' ', 'T');
        if (normalized.length > 16) normalized = normalized.slice(0, 16);
        return normalized;
    }

    function meetingTypeLabel(value) {
        const v = String(value || '').trim();
        if (v === '线上') return t('empOrdersOptOnline', '线上');
        return t('empOrdersOptOffline', '面谈');
    }

    async function ensureAccess() {
        try {
            const res = await fetch('/my', { credentials: 'include' });
            const user = await res.json();
            if (!user?.username || !allowedRoles.includes(user.role)) {
                alert(t('empOrdersMsgNoAccess', '权限不足或未登录'));
                window.location.href = '../login.html';
                return false;
            }
            return true;
        } catch (err) {
            window.location.href = '../login.html';
            return false;
        }
    }

    function wireSidebar(setSection, syncOrderFormTexts) {
        const sidebarLinks = Array.from(document.querySelectorAll('.sidebar a[data-section]'));
        sidebarLinks.forEach(a => {
            a.addEventListener('click', (e) => {
                e.preventDefault();
                setSection(a.dataset.section);
                if (a.dataset.section === 'orderFormSection') syncOrderFormTexts();
            });
        });
        return sidebarLinks;
    }

    function setSection(id, sidebarLinks) {
        document.querySelectorAll('.main .section').forEach(sec => {
            sec.classList.toggle('active', sec.id === id);
        });
        sidebarLinks.forEach(a => a.classList.toggle('active', a.dataset.section === id));
    }

    function initOrders() {
        const orderTableBody = document.getElementById('orderTableBody');
        const orderForm = document.getElementById('orderForm');
        const orderMessage = document.getElementById('orderMessage');
        const orderSubmitBtn = document.getElementById('orderSubmitBtn');
        const cancelEditBtn = document.getElementById('cancelEditBtn');
        const refreshOrdersBtn = document.getElementById('refreshOrdersBtn');
        const formTitle = document.getElementById('formTitle');
        let editingOrderId = null;

        async function loadOrders() {
            orderTableBody.innerHTML = `<tr><td colspan="9" class="empty-state">${t('empOrdersMsgLoading', '加载中...')}</td></tr>`;
            try {
                const res = await fetch('/api/orders', { credentials: 'include' });
                const rows = await res.json();
                if (!Array.isArray(rows) || rows.length === 0) {
                    orderTableBody.innerHTML = `<tr><td colspan="9" class="empty-state">${t('empOrdersMsgEmpty', '暂无订单')}</td></tr>`;
                    return;
                }
                orderTableBody.innerHTML = '';
                rows.forEach(order => {
                    const tr = document.createElement('tr');
                    const closedText = order.is_closed ? t('yes', '是') : t('no', '否');
                    const deadlineText = order.deadline && order.deadline !== 'none' ? order.deadline : t('noneLabel', '无');
                    tr.innerHTML = `
                        <td>${order.id}</td>
                        <td>${escapeHtml(order.name)}</td>
                        <td>${escapeHtml(order.buyer || '-')}</td>
                        <td>${formatPrice(order.price)}</td>
                        <td>${escapeHtml(meetingTypeLabel(order.meeting_type || '面谈'))}</td>
                        <td>${formatDisplayDatetime(order.signed_at)}</td>
                        <td>${closedText}</td>
                        <td>${escapeHtml(deadlineText)}</td>
                        <td><button type="button" class="edit" data-id="${order.id}">${t('empOrdersBtnEdit', '编辑')}</button></td>
                    `;
                    tr.querySelector('button')?.addEventListener('click', () => fillForm(order));
                    orderTableBody.appendChild(tr);
                });
            } catch (err) {
                console.error(err);
                orderTableBody.innerHTML = `<tr><td colspan="9" class="empty-state error">${t('empOrdersMsgLoadFailed', '加载失败')}</td></tr>`;
            }
        }

        function fillForm(order) {
            editingOrderId = order.id;
            orderForm.elements['name'].value = order.name || '';
            orderForm.elements['buyer'].value = order.buyer || '';
            orderForm.elements['price'].value = order.price ?? '';
            orderForm.elements['meeting_type'].value = order.meeting_type || '面谈';
            orderForm.elements['signed_time'].value = toDatetimeLocal(order.signed_at);
            orderForm.elements['is_closed'].value = Number(order.is_closed) ? '1' : '0';
            orderForm.elements['deadline'].value = order.deadline && order.deadline !== 'none' ? toDatetimeLocal(order.deadline) : '';
            orderSubmitBtn.innerText = t('empOrdersBtnSave', '保存修改');
            cancelEditBtn.style.display = 'inline-flex';
            formTitle.innerText = t('empOrdersFormEditTitle', '编辑订单');
            if (typeof goToSection === 'function') goToSection('orderFormSection');
        }

        function resetForm() {
            editingOrderId = null;
            orderForm.reset();
            orderSubmitBtn.innerText = t('empOrdersBtnCreate', '创建订单');
            cancelEditBtn.style.display = 'none';
            formTitle.innerText = t('empOrdersFormNewTitle', '新建订单');
            orderMessage.textContent = '';
            orderMessage.className = 'message';
        }

        function syncOrderFormTexts() {
            if (editingOrderId) {
                formTitle.innerText = t('empOrdersFormEditTitle', '编辑订单');
                orderSubmitBtn.innerText = t('empOrdersBtnSave', '保存修改');
            } else {
                formTitle.innerText = t('empOrdersFormNewTitle', '新建订单');
                orderSubmitBtn.innerText = t('empOrdersBtnCreate', '创建订单');
            }
        }

        orderForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const formData = new FormData(orderForm);
            const payload = {
                name: formData.get('name'),
                buyer: formData.get('buyer'),
                price: formData.get('price'),
                meeting_type: formData.get('meeting_type'),
                signed_time: formData.get('signed_time'),
                is_closed: formData.get('is_closed'),
                deadline: formData.get('deadline')
            };
            if (editingOrderId) payload.id = editingOrderId;
            const url = editingOrderId ? '/api/orders/update' : '/api/orders';
            try {
                const res = await fetch(url, {
                    method: 'POST',
                    credentials: 'include',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(payload)
                });
                const data = await res.json();
                if (!data.success) throw new Error(data.message || t('empOrdersMsgOpFailed', '操作失败'));
                orderMessage.textContent = data.message || t('empOrdersMsgOpSuccess', '操作成功');
                orderMessage.className = 'message success';
                resetForm();
                loadOrders();
            } catch (err) {
                orderMessage.textContent = err.message || t('empOrdersMsgOpFailed', '操作失败');
                orderMessage.className = 'message error';
            }
        });

        cancelEditBtn.addEventListener('click', resetForm);
        refreshOrdersBtn.addEventListener('click', () => loadOrders());

        return { loadOrders, resetForm, syncOrderFormTexts, fillForm };
    }

    function initCommute() {
        const commuteTodayGrid = document.getElementById('commuteTodayGrid');
        const commuteTodayMsg = document.getElementById('commuteTodayMsg');
        const commuteCheckinBtn = document.getElementById('commuteCheckinBtn');
        const commuteTableBody = document.getElementById('commuteTableBody');
        const commuteMonthPicker = document.getElementById('commuteMonthPicker');
        const refreshCommuteBtn = document.getElementById('refreshCommuteBtn');
        const exemptForm = document.getElementById('exemptForm');
        const targetAdminSelect = document.getElementById('targetAdminSelect');
        const exemptMsg = document.getElementById('exemptMsg');
        const useTimeRange = document.getElementById('useTimeRange');
        const startTimeWrap = document.getElementById('startTimeWrap');
        const endTimeWrap = document.getElementById('endTimeWrap');

        function setTodayMsg(text, type) {
            commuteTodayMsg.textContent = text || '';
            commuteTodayMsg.className = type ? `message ${type}` : 'message';
        }

    function statusLabel(status) {
        const map = {
            need: t('empCommuteStatusNeed', '待签到'),
            checked_in: t('empCommuteStatusChecked', '已签到'),
            weekend: t('empCommuteStatusWeekend', '周末免签'),
            holiday: t('empCommuteStatusHoliday', '节假日免签'),
            exempt: t('empCommuteStatusExempt', '管理员批准免签'),
            pending: t('empCommuteStatusPending', '免签待审批'),
            missed: t('empCommuteStatusMissed', '缺勤'),
            future: t('empCommuteStatusFuture', '未到')
        };
        return map[status] || status;
    }

        function translateHolidayName(name) {
            const raw = String(name || '').trim();
            const isEn = window.appI18n && appI18n.getLanguage && appI18n.getLanguage() === 'en';
            if (!isEn) return raw;
            const map = {
                '元旦': 'holidayName_newyear',
                '劳动节': 'holidayName_labor',
                '国庆节': 'holidayName_national',
                '春节': 'holidayName_spring',
                '除夕': 'holidayName_eve',
                '清明节': 'holidayName_qingming',
                '端午节': 'holidayName_dragon',
                '中秋节': 'holidayName_midautumn'
            };
            const key = map[raw];
            return key ? t(key, raw) : raw;
        }

        function formatDateTimeText(v) {
            if (!v) return '-';
            return String(v).replace('T', ' ').replace('Z', '');
        }

        async function loadAdminOptions() {
            try {
                const rows = await fetch('/api/adminUsers', { credentials: 'include' }).then(r => r.json());
                targetAdminSelect.innerHTML = '';
                (rows || []).forEach(a => {
                    const name = a.nickname || a.username || '';
                    const opt = document.createElement('option');
                    opt.value = String(a.id);
                    opt.textContent = name ? `${name} (${a.username})` : a.username;
                    targetAdminSelect.appendChild(opt);
                });
                if (!targetAdminSelect.options.length) {
                    const opt = document.createElement('option');
                    opt.value = '';
                    opt.textContent = '-';
                    targetAdminSelect.appendChild(opt);
                }
            } catch (err) {
                targetAdminSelect.innerHTML = '<option value="">-</option>';
            }
        }

        async function loadCommuteToday() {
            setTodayMsg('', '');
            try {
                const data = await fetch('/api/commute/today', { credentials: 'include' }).then(r => r.json());
                if (!data?.success) throw new Error(translateServerMessage(data?.message) || t('empCommuteMsgLoadFailed', '加载失败'));

                const rows = [];
                rows.push({ k: t('empCommuteThDate', '日期'), v: data.today });

                let s = 'future';
                if (!data.isWorkday) s = data.weekend ? 'weekend' : 'holiday';
                else if (data.checkinAt) s = 'checked_in';
                else if (data.approvedExempt && data.approvedActiveNow) s = 'exempt';
                else if (data.pendingExempt) s = 'pending';
                else if (data.needsCheckin) s = 'need';

                rows.push({ k: t('empCommuteThStatus', '状态'), v: statusLabel(s) });
                rows.push({ k: t('empCommuteThCheckinAt', '签到时间'), v: data.checkinAt ? formatDateTimeText(data.checkinAt) : '-' });
                const note = (data.holidayName ? translateHolidayName(data.holidayName) : '')
                    || (data.approvedExempt ? `${data.approvedExempt.start_date} ~ ${data.approvedExempt.end_date}${data.approvedExempt.start_time && data.approvedExempt.end_time ? ` (${data.approvedExempt.start_time}-${data.approvedExempt.end_time})` : ''}` : '')
                    || (data.pendingExempt ? `${data.pendingExempt.start_date} ~ ${data.pendingExempt.end_date}${data.pendingExempt.start_time && data.pendingExempt.end_time ? ` (${data.pendingExempt.start_time}-${data.pendingExempt.end_time})` : ''}` : '')
                    || '-';
                rows.push({ k: t('empCommuteThNote', '备注'), v: note });

                commuteTodayGrid.innerHTML = rows.map(r => `<div class="kv"><div class="k">${escapeHtml(r.k)}</div><div class="v">${escapeHtml(r.v)}</div></div>`).join('');

                const showCheckin = Boolean(data.isWorkday && data.needsCheckin);
                commuteCheckinBtn.style.display = showCheckin ? 'inline-flex' : 'none';
            } catch (err) {
                commuteTodayGrid.innerHTML = '';
                setTodayMsg(err.message || t('empCommuteMsgLoadFailed', '加载失败'), 'error');
                commuteCheckinBtn.style.display = 'none';
            }
        }

        async function doCheckin() {
            try {
                commuteCheckinBtn.disabled = true;
                commuteCheckinBtn.textContent = t('empCommuteCheckingIn', '签到中...');
                const data = await fetch('/api/commute/checkin', { method: 'POST', credentials: 'include' }).then(r => r.json());
                if (!data?.success) throw new Error(translateServerMessage(data?.message) || t('empCommuteMsgLoadFailed', '加载失败'));
                await loadCommuteToday();
                await loadCommuteRecords();
            } catch (err) {
                setTodayMsg(err.message || t('empCommuteMsgLoadFailed', '加载失败'), 'error');
            } finally {
                commuteCheckinBtn.disabled = false;
                commuteCheckinBtn.textContent = t('empCommuteCheckinBtn', '签到');
            }
        }

        function getMonthStr() {
            const v = String(commuteMonthPicker.value || '').trim();
            if (v && /^\d{4}-\d{2}$/.test(v)) return v;
            const now = new Date();
            return `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}`;
        }

        async function loadCommuteRecords() {
            commuteTableBody.innerHTML = `<tr><td colspan="4" class="empty-state">${t('empCommuteMsgLoading', '加载中...')}</td></tr>`;
            try {
                const month = getMonthStr();
                const data = await fetch(`/api/commute/records?month=${encodeURIComponent(month)}`, { credentials: 'include' }).then(r => r.json());
                if (!data?.success) throw new Error(translateServerMessage(data?.message) || t('empCommuteMsgLoadFailed', '加载失败'));
                const rows = data.records || [];
                if (!Array.isArray(rows) || rows.length === 0) {
                    commuteTableBody.innerHTML = `<tr><td colspan="4" class="empty-state">${t('adminCommuteMsgEmpty', '暂无记录')}</td></tr>`;
                    return;
                }
                commuteTableBody.innerHTML = '';
                rows.forEach(r => {
                    const tr = document.createElement('tr');
                    tr.innerHTML = `
                        <td>${escapeHtml(r.date)}</td>
                        <td>${escapeHtml(statusLabel(r.status))}</td>
                        <td>${escapeHtml(r.checkinAt ? formatDateTimeText(r.checkinAt) : '-')}</td>
                        <td>${escapeHtml(r.note || '-')}</td>
                    `;
                    commuteTableBody.appendChild(tr);
                });
            } catch (err) {
                console.error(err);
                commuteTableBody.innerHTML = `<tr><td colspan="4" class="empty-state error">${t('empCommuteMsgLoadFailed', '加载失败')}</td></tr>`;
            }
        }

        useTimeRange.addEventListener('change', () => {
            const on = Boolean(useTimeRange.checked);
            startTimeWrap.style.display = on ? '' : 'none';
            endTimeWrap.style.display = on ? '' : 'none';
            if (!on) {
                exemptForm.elements['start_time'].value = '';
                exemptForm.elements['end_time'].value = '';
            }
        });

        exemptForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            exemptMsg.textContent = '';
            exemptMsg.className = 'message';
            const formData = new FormData(exemptForm);
            const reason = String(formData.get('reason') || '').trim();
            const payload = {
                target_admin_id: formData.get('target_admin_id'),
                start_date: formData.get('start_date'),
                end_date: formData.get('end_date'),
                reason
            };
            if (useTimeRange.checked) {
                payload.start_time = formData.get('start_time');
                payload.end_time = formData.get('end_time');
            }
            if (!reason) {
                exemptMsg.textContent = t('empCommuteMsgNeedReason', '请填写原因');
                exemptMsg.className = 'message error';
                return;
            }
            try {
                const res = await fetch('/api/commute/exemptRequests', {
                    method: 'POST',
                    credentials: 'include',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(payload)
                });
                const data = await res.json();
                if (!data.success) throw new Error(translateServerMessage(data.message) || t('empOrdersMsgOpFailed', '操作失败'));
                exemptMsg.textContent = t('empCommuteMsgSubmitted', '已提交');
                exemptMsg.className = 'message success';
                await loadCommuteToday();
                await loadCommuteRecords();
            } catch (err) {
                exemptMsg.textContent = translateServerMessage(err.message) || t('empCommuteMsgLoadFailed', '加载失败');
                exemptMsg.className = 'message error';
            }
        });

        commuteCheckinBtn.addEventListener('click', doCheckin);
        refreshCommuteBtn.addEventListener('click', () => loadCommuteRecords());
        commuteMonthPicker.addEventListener('change', () => loadCommuteRecords());

        async function init() {
            await loadAdminOptions();
            await loadCommuteToday();
            await loadCommuteRecords();
        }

        return { init, loadCommuteToday, loadCommuteRecords };
    }

    async function init() {
        const ok = await ensureAccess();
        if (!ok) return;

        const refreshThemeLabel = initThemeToggle();
        if (window.appI18n) {
            appI18n.initLanguageToggle('[data-lang-btn]');
        }

        const orders = initOrders();
        const commute = initCommute();

        const sidebarLinks = wireSidebar(
            (id) => setSection(id, sidebarLinks),
            () => orders.syncOrderFormTexts()
        );
        goToSection = (id) => setSection(id, sidebarLinks);

        // Default section
        setSection('orderList', sidebarLinks);

        const now = new Date();
        const monthEl = document.getElementById('commuteMonthPicker');
        if (monthEl) monthEl.value = `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}`;

        const todayStr = `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}-${String(now.getDate()).padStart(2, '0')}`;
        const exemptForm = document.getElementById('exemptForm');
        if (exemptForm) {
            exemptForm.elements['start_date'].value = todayStr;
            exemptForm.elements['end_date'].value = todayStr;
        }

        orders.resetForm();
        orders.syncOrderFormTexts();
        orders.loadOrders();
        await commute.init();

        document.addEventListener('appLanguageChange', () => {
            orders.syncOrderFormTexts();
            orders.loadOrders();
            commute.loadCommuteToday();
            commute.loadCommuteRecords();
            refreshThemeLabel();
        });
    }

    window.addEventListener('DOMContentLoaded', init);
})();
