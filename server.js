const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const path = require('path');
const bodyParser = require('body-parser');
const cookieParser = require('cookie-parser');
const bcrypt = require('bcryptjs');
const multer = require('multer');
const fs = require('fs');
const XLSX = require('xlsx');
const util = require('util');

const app = express();
const PORT = 3000;
const SERVER_START_TIMESTAMP = Date.now();
let SITE_FIRST_START_TIMESTAMP = null;
const ACTIVE_USER_DAYS_DEFAULT = 7;
const ACTIVE_USER_DAYS_MIN = 3;
const ACTIVE_USER_DAYS_MAX = 10;
const LEVEL_ANOMALY_DEFAULT_DAYS = 7;
const LEVEL_ANOMALY_DEFAULT_DELTA = 5;

const DEFAULT_ROLE_PERMISSIONS = {
    super_admin: { users: 'edit', products: 'edit', stats: 'view', data: 'edit', system: 'edit', orders: 'edit', commute: 'edit' },
    admin: { users: 'edit', products: 'edit', stats: 'view', data: 'edit', system: 'view', orders: 'edit', commute: 'edit' },
    employee: { users: 'none', products: 'none', stats: 'view', data: 'view', system: 'view', orders: 'edit', commute: 'none' },
    user: { users: 'none', products: 'none', stats: 'none', data: 'none', system: 'none', orders: 'none', commute: 'none' }
};

// ================== 中间件 ==================
app.use(bodyParser.json());
app.use(bodyParser.urlencoded({ extended: true }));
app.use(cookieParser());
app.use(express.static(path.join(__dirname))); // 静态文件

function getAuthUsername(req) {
    const p = String(req.path || '');
    if (p.startsWith('/admin')) {
        return req.cookies.admin_username || req.cookies.username || null;
    }
    return req.cookies.username || null;
}

// ================== 数据库 ==================
const db = new sqlite3.Database(path.join(__dirname, 'mysite.db'), err => {
    if (err) {
        console.error('❌ 无法连接数据库:', err.message);
    } else {
        console.log('✅ 成功连接数据库 mysite.db');

        db.run(`CREATE TABLE IF NOT EXISTS users (
                                                     id INTEGER PRIMARY KEY AUTOINCREMENT,
                                                     username TEXT UNIQUE NOT NULL,
                                                     nickname TEXT,
                                                     email TEXT,
                                                     phone TEXT,
                                                     password TEXT NOT NULL,
                                                     role TEXT DEFAULT 'user',
                                                     avatar TEXT,
                                                     level INTEGER DEFAULT 0,
                                                     created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )`);
        db.run(`CREATE TABLE IF NOT EXISTS user_signins (
                                                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                                                            user_id INTEGER NOT NULL,
                                                            sign_date TEXT NOT NULL,
                                                            UNIQUE(user_id, sign_date)
                )`);
        db.run('CREATE INDEX IF NOT EXISTS idx_user_signins_user_date ON user_signins(user_id, sign_date)');
        db.run(`CREATE TABLE IF NOT EXISTS user_level_logs (
                                                             id INTEGER PRIMARY KEY AUTOINCREMENT,
                                                             user_id INTEGER NOT NULL,
                                                             old_level INTEGER NOT NULL,
                                                             new_level INTEGER NOT NULL,
                                                             delta INTEGER NOT NULL,
                                                             reason TEXT,
                                                             operator_id INTEGER,
                                                             created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )`);
        db.run(`CREATE TABLE IF NOT EXISTS admin_logs (
                                                       id INTEGER PRIMARY KEY AUTOINCREMENT,
                                                       username TEXT,
                                                       action TEXT,
                                                       detail TEXT,
                                                       ip TEXT,
                                                       created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )`);
        db.run(`CREATE TABLE IF NOT EXISTS announcements (
                                                          id INTEGER PRIMARY KEY AUTOINCREMENT,
                                                          title TEXT NOT NULL,
                                                          content TEXT,
                                                          status TEXT DEFAULT 'active',
                                                          created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )`);
        db.run(`CREATE TABLE IF NOT EXISTS announcement_comments (
                                                                  id INTEGER PRIMARY KEY AUTOINCREMENT,
                                                                  announcement_id INTEGER NOT NULL,
                                                                  user_id INTEGER NOT NULL,
                                                                  content TEXT NOT NULL,
                                                                  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )`);
        db.run(`CREATE TABLE IF NOT EXISTS system_settings (
                                                            key TEXT PRIMARY KEY,
                                                            value TEXT
                )`, () => {
            // 初始化：角色权限默认值
            db.get('SELECT value FROM system_settings WHERE key=?', ['role_permissions'], (err, row) => {
                if (err) return;
                if (!row) {
                    db.run(
                        'INSERT INTO system_settings (key,value) VALUES (?,?)',
                        ['role_permissions', JSON.stringify(DEFAULT_ROLE_PERMISSIONS)]
                    );
                }
            });

            // 初始化：站点首次启动时间（用于“网站运行总时间”）
            db.get('SELECT value FROM system_settings WHERE key=?', ['site_first_start_timestamp'], (err, row) => {
                if (err) return;
                const raw = row?.value;
                const parsed = Number(raw);
                if (Number.isFinite(parsed) && parsed > 0) {
                    SITE_FIRST_START_TIMESTAMP = parsed;
                    return;
                }
                SITE_FIRST_START_TIMESTAMP = SERVER_START_TIMESTAMP;
                db.run(
                    'INSERT OR REPLACE INTO system_settings (key,value) VALUES (?,?)',
                    ['site_first_start_timestamp', String(SERVER_START_TIMESTAMP)]
                );
            });
        });
        db.run(`CREATE TABLE IF NOT EXISTS security_settings (
                                                              id INTEGER PRIMARY KEY,
                                                              min_password_len INTEGER DEFAULT 6,
                                                              max_login_attempts INTEGER DEFAULT 5,
                                                              lock_minutes INTEGER DEFAULT 10,
                                                              ip_whitelist TEXT
                )`);
        db.run(`CREATE TABLE IF NOT EXISTS login_attempts (
                                                           id INTEGER PRIMARY KEY AUTOINCREMENT,
                                                           username TEXT,
                                                           ip TEXT,
                                                           fail_count INTEGER DEFAULT 0,
                                                           last_fail TIMESTAMP
                )`);
        db.run('CREATE UNIQUE INDEX IF NOT EXISTS idx_login_attempts_user_ip ON login_attempts(username, ip)');

        db.get('SELECT id FROM security_settings WHERE id=1', (err, row) => {
            if (err) return;
            if (!row) {
                db.run(
                    'INSERT INTO security_settings (id,min_password_len,max_login_attempts,lock_minutes,ip_whitelist) VALUES (1,6,5,10,?)',
                    ['']
                );
            }
        });
        // 兼容旧库：补上 nickname / level 字段
        db.all('PRAGMA table_info(users)', (err, columns) => {
            if (err || !Array.isArray(columns)) return;
            const hasNickname = columns.some(c => c.name === 'nickname');
            if (!hasNickname) {
                db.run('ALTER TABLE users ADD COLUMN nickname TEXT');
            }
            const hasLevel = columns.some(c => c.name === 'level');
            if (!hasLevel) {
                db.run('ALTER TABLE users ADD COLUMN level INTEGER DEFAULT 0');
                // 初次添加 level 时，用签到天数初始化
                db.run(
                    `UPDATE users
                     SET level = (
                         SELECT COUNT(*) FROM user_signins WHERE user_id = users.id
                     )`
                );
            }
        });

        db.run(`CREATE TABLE IF NOT EXISTS products (
                                                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                                                        title TEXT,
                                                        description TEXT,
                                                        image TEXT,
                                                        price REAL DEFAULT 0,
                                                        created_by INTEGER,
                                                        remind_to TEXT,
                                                        display_order INTEGER DEFAULT 0,
                                                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )`);

        db.run(`CREATE TABLE IF NOT EXISTS comments (
                                                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                                                        product_id INTEGER NOT NULL,
                                                        user_id INTEGER NOT NULL,
                                                        content TEXT NOT NULL,
                                                        rating INTEGER DEFAULT 5,
                                                        remind_to TEXT,
                                                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )`);
        db.serialize(() => {
            const safeRun = sql => db.run(sql, err => {
                if (err) console.error('短视频表结构初始化失败:', err.message);
            });
            safeRun(`CREATE TABLE IF NOT EXISTS short_videos (
                                                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                                                        user_id INTEGER NOT NULL,
                                                        title TEXT NOT NULL,
                                                        description TEXT DEFAULT '',
                                                        video_url TEXT NOT NULL,
                                                        cover_url TEXT DEFAULT '',
                                                        duration_sec INTEGER DEFAULT 0,
                                                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )`);
            safeRun(`CREATE TABLE IF NOT EXISTS short_video_likes (
                                                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                                                        video_id INTEGER NOT NULL,
                                                        user_id INTEGER NOT NULL,
                                                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )`);
            safeRun(`CREATE TABLE IF NOT EXISTS short_video_favorites (
                                                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                                                        video_id INTEGER NOT NULL,
                                                        user_id INTEGER NOT NULL,
                                                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )`);
            safeRun(`CREATE TABLE IF NOT EXISTS short_video_comments (
                                                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                                                        video_id INTEGER NOT NULL,
                                                        user_id INTEGER NOT NULL,
                                                        content TEXT NOT NULL,
                                                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )`);
            safeRun('CREATE UNIQUE INDEX IF NOT EXISTS idx_short_video_likes_video_user ON short_video_likes(video_id, user_id)');
            safeRun('CREATE UNIQUE INDEX IF NOT EXISTS idx_short_video_favorites_video_user ON short_video_favorites(video_id, user_id)');
            safeRun('CREATE INDEX IF NOT EXISTS idx_short_videos_created_at ON short_videos(created_at DESC)');
            safeRun('CREATE INDEX IF NOT EXISTS idx_short_video_comments_video_created ON short_video_comments(video_id, created_at DESC)');
        });
        // 兼容旧库：补上 rating / remind_to 字段
        db.all('PRAGMA table_info(comments)', (err, columns) => {
            if (err || !Array.isArray(columns)) return;
            const hasRating = columns.some(c => c.name === 'rating');
            if (!hasRating) {
                db.run('ALTER TABLE comments ADD COLUMN rating INTEGER DEFAULT 5');
            }
            const hasRemindTo = columns.some(c => c.name === 'remind_to');
            if (!hasRemindTo) {
                db.run('ALTER TABLE comments ADD COLUMN remind_to TEXT');
            }
        });

        db.run(`CREATE TABLE IF NOT EXISTS orders (
                                                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                                                        name TEXT NOT NULL,
                                                        buyer TEXT,
                                                        price REAL DEFAULT 0,
                                                        meeting_type TEXT,
                                                        signed_at TEXT,
                                                        is_closed INTEGER DEFAULT 0,
                                                        deadline TEXT DEFAULT 'none',
                                                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                                                        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )`);

        db.run(`CREATE TABLE IF NOT EXISTS commute_logs (
                                                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                                                        user_id INTEGER NOT NULL,
                                                        date TEXT NOT NULL,
                                                        checkin_at TEXT NOT NULL,
                                                        UNIQUE(user_id, date)
                )`);
        db.run(`CREATE TABLE IF NOT EXISTS commute_holidays (
                                                        date TEXT PRIMARY KEY,
                                                        name TEXT,
                                                        created_by INTEGER,
                                                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )`);
        db.run(`CREATE TABLE IF NOT EXISTS commute_exempt_requests (
                                                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                                                        user_id INTEGER NOT NULL,
                                                        target_admin_id INTEGER NOT NULL,
                                                        start_date TEXT NOT NULL,
                                                        end_date TEXT NOT NULL,
                                                        start_time TEXT,
                                                        end_time TEXT,
                                                        reason TEXT NOT NULL,
                                                        status TEXT DEFAULT 'pending',
                                                        decided_by INTEGER,
                                                        decided_at TEXT,
                                                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )`);

        // 兼容旧库：补上 start_time / end_time 字段
        db.all('PRAGMA table_info(commute_exempt_requests)', (err, columns) => {
            if (err || !Array.isArray(columns)) return;
            const hasStartTime = columns.some(c => c.name === 'start_time');
            const hasEndTime = columns.some(c => c.name === 'end_time');
            if (!hasStartTime) db.run('ALTER TABLE commute_exempt_requests ADD COLUMN start_time TEXT');
            if (!hasEndTime) db.run('ALTER TABLE commute_exempt_requests ADD COLUMN end_time TEXT');
        });

        db.run(`CREATE TABLE IF NOT EXISTS chat_rooms (
                                                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                                                        name TEXT,
                                                        is_group INTEGER DEFAULT 1,
                                                        created_by INTEGER,
                                                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )`);
        db.run(`CREATE TABLE IF NOT EXISTS chat_room_members (
                                                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                                                        room_id INTEGER NOT NULL,
                                                        user_id INTEGER NOT NULL,
                                                        joined_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                                                        UNIQUE(room_id,user_id)
                )`);
        db.run(`CREATE TABLE IF NOT EXISTS chat_messages (
                                                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                                                        room_id INTEGER NOT NULL,
                                                        sender_id INTEGER NOT NULL,
                                                        type TEXT DEFAULT 'text',
                                                        content TEXT,
                                                        file_path TEXT,
                                                        file_name TEXT,
                                                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )`);


        // 兼容旧库：补上 price / created_by / remind_to 字段
        db.all('PRAGMA table_info(products)', (err, columns) => {
            if (err || !Array.isArray(columns)) return;
            const hasPrice = columns.some(c => c.name === 'price');
            if (!hasPrice) {
                db.run('ALTER TABLE products ADD COLUMN price REAL DEFAULT 0');
            }
            const hasCreatedBy = columns.some(c => c.name === 'created_by');
            if (!hasCreatedBy) {
                db.run('ALTER TABLE products ADD COLUMN created_by INTEGER');
            }
            const hasRemindTo = columns.some(c => c.name === 'remind_to');
            if (!hasRemindTo) {
                db.run('ALTER TABLE products ADD COLUMN remind_to TEXT');
            }
        });

        // 自动创建超级管理员
        const superPass = bcrypt.hashSync('admin*#123456', 10);
        db.get('SELECT id FROM users WHERE username="super_admin"', [], (err, row) => {
            if (!row) {
                db.run(
                    'INSERT INTO users (username,email,phone,password,role) VALUES (?,?,?,?,?)',
                    [
                        'super_admin',
                        'bodawujiang2024@outlook.com',
                        '19550195863',
                        superPass,
                        'super_admin'
                    ]
                );
            }
        });
    }
});

// ================== multer 配置 ==================
const uploadDir = path.join(__dirname, 'uploads');
if (!fs.existsSync(uploadDir)) fs.mkdirSync(uploadDir);
const videosDir = path.join(uploadDir, 'videos');
if (!fs.existsSync(videosDir)) fs.mkdirSync(videosDir);
const dataDir = path.join(__dirname, 'uploads', 'data');
if (!fs.existsSync(dataDir)) fs.mkdirSync(dataDir);

const storage = multer.diskStorage({
    destination: (req, file, cb) => cb(null, uploadDir),
    filename: (req, file, cb) => {
        const ext = path.extname(file.originalname);
        const name = getAuthUsername(req) || 'unknown';
        cb(null, name + '_' + Date.now() + ext);
    }
});
const upload = multer({ storage });
const shortVideoUpload = multer({
    storage: multer.diskStorage({
        destination: (req, file, cb) => cb(null, videosDir),
        filename: (req, file, cb) => {
            const ext = path.extname(file.originalname || '').toLowerCase();
            const safeExt = ['.mp4', '.webm'].includes(ext) ? ext : '.mp4';
            const name = req.cookies.username || 'unknown';
            cb(null, name + '_' + Date.now() + safeExt);
        }
    }),
    limits: { fileSize: 300 * 1024 * 1024 },
    fileFilter: (req, file, cb) => {
        const mime = String(file.mimetype || '').toLowerCase();
        const ext = path.extname(file.originalname || '').toLowerCase();
        const allowedMime = ['video/mp4', 'video/webm'];
        const allowedExt = ['.mp4', '.webm'];
        if (!allowedMime.includes(mime) || !allowedExt.includes(ext)) {
            return cb(new Error('仅支持 MP4/WebM 视频'));
        }
        cb(null, true);
    }
});
const dataUpload = multer({ storage: multer.diskStorage({
    destination: (req, file, cb) => cb(null, dataDir),
    filename: (req, file, cb) => {
        const safeName = 'db_' + Date.now() + path.extname(file.originalname || '.db');
        cb(null, safeName);
    }
})});

function requireAdmin(req, res, next) {
    const username = getAuthUsername(req);
    if (!username) return res.status(401).json({ error: '未登录' });
    db.get('SELECT id, role FROM users WHERE username=?', [username], (err, row) => {
        if (err || !row) return res.status(500).json({ error: '服务器错误' });
        if (row.role !== 'admin' && row.role !== 'super_admin')
            return res.status(403).json({ error: '权限不足' });
        req.userRole = row.role;
        next();
    });
}

function requireSuperAdmin(req, res, next) {
    const username = getAuthUsername(req);
    if (!username) return res.status(401).json({ success: false, message: '未登录' });
    db.get('SELECT role FROM users WHERE username=?', [username], (err, row) => {
        if (err || !row) return res.json({ success: false, message: '服务器错误' });
        if (row.role !== 'super_admin')
            return res.json({ success: false, message: '只有超级管理员可操作' });
        next();
    });
}

function requireLogin(req, res, next) {
    const username = req.cookies.username;
    if (!username)
        return res.status(401).json({ success: false, message: '未登录' });
    db.get('SELECT id,username,nickname,role FROM users WHERE username=?', [username], (err, row) => {
        if (err || !row)
            return res.status(401).json({ success: false, message: '登录状态失效' });
        req.currentUser = row;
        next();
    });
}

function getClientIp(req) {
    const xf = req.headers['x-forwarded-for'];
    if (xf) return String(xf).split(',')[0].trim();
    return req.ip || req.connection?.remoteAddress || '';
}

function logAdmin(req, action, detail) {
    const username = getAuthUsername(req) || '';
    const ip = getClientIp(req);
    db.run(
        'INSERT INTO admin_logs (username, action, detail, ip) VALUES (?,?,?,?)',
        [username, action, detail || '', ip]
    );
}

function normalizePermissions(raw) {
    let parsed = raw;
    if (typeof raw === 'string') {
        try {
            parsed = JSON.parse(raw);
        } catch {
            parsed = {};
        }
    }
    if (!parsed || typeof parsed !== 'object') {
        parsed = {};
    }
    const normalized = {};
    const roles = new Set([...Object.keys(DEFAULT_ROLE_PERMISSIONS), ...Object.keys(parsed)]);
    roles.forEach(role => {
        const base = DEFAULT_ROLE_PERMISSIONS[role] || {};
        const extra = parsed[role] || {};
        normalized[role] = { ...base, ...extra };
    });
    return normalized;
}

function getSecuritySettings(cb) {
    db.get('SELECT * FROM security_settings WHERE id=1', (err, row) => {
        if (err || !row) {
            return cb({
                min_password_len: 6,
                max_login_attempts: 5,
                lock_minutes: 10,
                ip_whitelist: ''
            });
        }
        cb(row);
    });
}

function requirePermission(moduleKey, requiredLevel) {
    return (req, res, next) => {
        const username = getAuthUsername(req);
        if (!username) return res.status(401).json({ error: '未登录' });
        db.get('SELECT role FROM users WHERE username=?', [username], (err, row) => {
            if (err || !row) return res.status(500).json({ error: '服务器错误' });
            const role = row.role;
            db.get('SELECT value FROM system_settings WHERE key=?', ['role_permissions'], (err2, row2) => {
                if (err2) return res.status(500).json({ error: '服务器错误' });
                let perms = DEFAULT_ROLE_PERMISSIONS;
                if (row2?.value) {
                    perms = normalizePermissions(row2.value);
                }
                const rolePerm = (perms && perms[role]) || {};
                const actual = rolePerm[moduleKey] || 'none';
                const allow =
                    (requiredLevel === 'view' && (actual === 'view' || actual === 'edit')) ||
                    (requiredLevel === 'edit' && actual === 'edit');
                if (!allow) return res.status(403).json({ error: '权限不足' });
                next();
            });
        });
    };
}

function calcLevelInfo(level) {
    const thresholds = [10, 30];
    let next = null;
    for (const t of thresholds) {
        if (level < t) { next = t; break; }
    }
    const prev = next === 10 ? 0 : next === 30 ? 10 : 30;
    const remaining = next ? Math.max(0, next - level) : 0;
    const progress = next ? Math.min(100, Math.round(((level - prev) / (next - prev)) * 100)) : 100;
    return { level, next, prev, remaining, progress };
}

function pad2(num) {
    return String(num).padStart(2, '0');
}

function toDateKey(dateObj) {
    return `${dateObj.getFullYear()}-${pad2(dateObj.getMonth() + 1)}-${pad2(dateObj.getDate())}`;
}

function dateKeyToUtcMs(dateKey) {
    const parts = String(dateKey || '').split('-').map(Number);
    if (parts.length !== 3 || parts.some(n => !Number.isFinite(n))) return NaN;
    return Date.UTC(parts[0], parts[1] - 1, parts[2]);
}

function addDaysToDateKey(dateKey, deltaDays) {
    const ms = dateKeyToUtcMs(dateKey);
    if (!Number.isFinite(ms)) return '';
    const next = new Date(ms + deltaDays * 24 * 60 * 60 * 1000);
    return `${next.getUTCFullYear()}-${pad2(next.getUTCMonth() + 1)}-${pad2(next.getUTCDate())}`;
}

function parsePageParams(req, defaultPageSize = 12, maxPageSize = 30) {
    const pageRaw = parseInt(req.query.page, 10);
    const pageSizeRaw = parseInt(req.query.pageSize, 10);
    const page = Number.isFinite(pageRaw) && pageRaw > 0 ? pageRaw : 1;
    const pageSize = Number.isFinite(pageSizeRaw) && pageSizeRaw > 0
        ? Math.min(pageSizeRaw, maxPageSize)
        : defaultPageSize;
    return { page, pageSize, offset: (page - 1) * pageSize };
}

async function getCurrentFrontUser(req) {
    const username = String(req.cookies.username || '').trim();
    if (!username) return null;
    return dbGetAsync('SELECT id, username, role, level FROM users WHERE username=?', [username]);
}

function canPublishShortVideo(user) {
    if (!user) return false;
    if (user.role === 'admin' || user.role === 'super_admin') return true;
    const level = Number(user.level || 0);
    return user.role === 'user' && level >= 40;
}

// ================== 首页 ==================
app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'index.html'));
});

// ================== ⭐ 前台商品展示接口（新增，用于首页联动） ==================
app.get('/api/products', (req, res) => {
    db.all(
        `SELECT p.id, p.title, p.description, p.image, p.price, p.remind_to,
                u.username AS author
         FROM products p
         LEFT JOIN users u ON u.id = p.created_by
         ORDER BY p.display_order DESC, p.id DESC`,
        [],
        (err, rows) => {
            if (err) {
                return res.status(500).json({ error: '数据库错误' });
            }
            res.json(rows);
        }
    );
});

const dbAllAsync = util.promisify(db.all.bind(db));
const dbGetAsync = util.promisify(db.get.bind(db));
const dbRunAsync = util.promisify(db.run.bind(db));

function runWithLastId(sql, params) {
    return new Promise((resolve, reject) => {
        db.run(sql, params, function (err) {
            if (err) return reject(err);
            resolve(this.lastID);
        });
    });
}

async function getRoomMembersMap(roomIds) {
    const map = new Map();
    if (!Array.isArray(roomIds) || roomIds.length === 0) return map;
    const placeholders = roomIds.map(() => '?').join(',');
    const members = await dbAllAsync(
        `SELECT m.room_id, u.id, u.username, u.nickname, u.avatar
         FROM chat_room_members m
         JOIN users u ON u.id = m.user_id
         WHERE m.room_id IN (${placeholders})
         ORDER BY u.username ASC`,
        roomIds
    );
    members.forEach(row => {
        const list = map.get(row.room_id) || [];
        list.push({
            id: row.id,
            username: row.username,
            nickname: row.nickname,
            avatar: row.avatar
        });
        map.set(row.room_id, list);
    });
    return map;
}

async function ensureRoomMember(roomId, userId) {
    const row = await dbGetAsync('SELECT 1 FROM chat_room_members WHERE room_id=? AND user_id=?', [
        roomId,
        userId
    ]);
    if (!row) throw new Error('forbidden');
}

// ================== 短视频展示（前台） ==================
app.get('/api/shortVideos', async (req, res) => {
    try {
        const { page, pageSize, offset } = parsePageParams(req, 12, 24);
        const currentUser = await getCurrentFrontUser(req);
        const currentUserId = currentUser?.id || 0;
        const rows = await dbAllAsync(
            `SELECT v.id,
                    v.user_id,
                    v.title,
                    v.description,
                    v.video_url,
                    v.cover_url,
                    v.duration_sec,
                    v.created_at,
                    u.username AS author,
                    IFNULL((SELECT COUNT(*) FROM short_video_likes l WHERE l.video_id = v.id), 0) AS likeCount,
                    IFNULL((SELECT COUNT(*) FROM short_video_favorites f WHERE f.video_id = v.id), 0) AS favoriteCount,
                    IFNULL((SELECT COUNT(*) FROM short_video_comments c WHERE c.video_id = v.id), 0) AS commentCount,
                    CASE
                        WHEN ? > 0 THEN EXISTS(SELECT 1 FROM short_video_likes l2 WHERE l2.video_id = v.id AND l2.user_id = ?)
                        ELSE 0
                    END AS likedByMe,
                    CASE
                        WHEN ? > 0 THEN EXISTS(SELECT 1 FROM short_video_favorites f2 WHERE f2.video_id = v.id AND f2.user_id = ?)
                        ELSE 0
                    END AS favoritedByMe
             FROM short_videos v
             JOIN users u ON u.id = v.user_id
             ORDER BY v.id DESC
             LIMIT ? OFFSET ?`,
            [currentUserId, currentUserId, currentUserId, currentUserId, pageSize, offset]
        );
        const totalRow = await dbGetAsync('SELECT COUNT(*) AS total FROM short_videos', []);
        res.json({
            success: true,
            page,
            pageSize,
            total: totalRow?.total || 0,
            rows: rows || []
        });
    } catch (err) {
        res.status(500).json({ success: false, message: '短视频加载失败' });
    }
});

app.post('/api/shortVideos', (req, res) => {
    shortVideoUpload.single('video')(req, res, async err => {
        const cleanupUploaded = () => {
            if (req.file?.path) fs.unlink(req.file.path, () => {});
        };
        if (err) {
            if (err.code === 'LIMIT_FILE_SIZE') {
                return res.status(400).json({ success: false, message: '视频文件不能超过300MB' });
            }
            return res.status(400).json({ success: false, message: err.message || '上传失败' });
        }
        try {
            const currentUser = await getCurrentFrontUser(req);
            if (!currentUser) {
                cleanupUploaded();
                return res.status(401).json({ success: false, message: '未登录' });
            }
            if (!canPublishShortVideo(currentUser)) {
                cleanupUploaded();
                return res.status(403).json({ success: false, message: '等级不足，需达到40级才能发布短视频' });
            }
            const title = String(req.body.title || '').trim();
            const description = String(req.body.description || '').trim();
            const durationSec = Number(req.body.durationSec || 0);
            if (!title) {
                cleanupUploaded();
                return res.status(400).json({ success: false, message: '标题不能为空' });
            }
            if (!req.file) {
                return res.status(400).json({ success: false, message: '请上传视频文件' });
            }
            if (Number.isFinite(durationSec) && durationSec > 180) {
                cleanupUploaded();
                return res.status(400).json({ success: false, message: '视频时长不能超过180秒' });
            }
            const videoUrl = `/uploads/videos/${req.file.filename}`;
            const videoId = await runWithLastId(
                `INSERT INTO short_videos (user_id, title, description, video_url, duration_sec)
                 VALUES (?, ?, ?, ?, ?)`,
                [currentUser.id, title, description, videoUrl, Math.max(0, Math.round(durationSec || 0))]
            );
            res.json({
                success: true,
                message: '发布成功',
                id: videoId
            });
        } catch (uploadErr) {
            cleanupUploaded();
            res.status(500).json({ success: false, message: '发布失败' });
        }
    });
});

app.post('/api/shortVideos/:id/like', async (req, res) => {
    try {
        const currentUser = await getCurrentFrontUser(req);
        if (!currentUser) return res.status(401).json({ success: false, message: '未登录' });
        const videoId = Number(req.params.id);
        if (!Number.isFinite(videoId) || videoId <= 0) {
            return res.status(400).json({ success: false, message: '视频ID无效' });
        }
        const video = await dbGetAsync('SELECT id FROM short_videos WHERE id=?', [videoId]);
        if (!video) return res.status(404).json({ success: false, message: '视频不存在' });

        const liked = await dbGetAsync(
            'SELECT id FROM short_video_likes WHERE video_id=? AND user_id=?',
            [videoId, currentUser.id]
        );
        if (liked) {
            await dbRunAsync('DELETE FROM short_video_likes WHERE id=?', [liked.id]);
        } else {
            await dbRunAsync(
                'INSERT OR IGNORE INTO short_video_likes (video_id, user_id) VALUES (?, ?)',
                [videoId, currentUser.id]
            );
        }
        const countRow = await dbGetAsync(
            'SELECT COUNT(*) AS total FROM short_video_likes WHERE video_id=?',
            [videoId]
        );
        res.json({ success: true, liked: !liked, likeCount: countRow?.total || 0 });
    } catch (err) {
        res.status(500).json({ success: false, message: '点赞失败' });
    }
});

app.post('/api/shortVideos/:id/favorite', async (req, res) => {
    try {
        const currentUser = await getCurrentFrontUser(req);
        if (!currentUser) return res.status(401).json({ success: false, message: '未登录' });
        const videoId = Number(req.params.id);
        if (!Number.isFinite(videoId) || videoId <= 0) {
            return res.status(400).json({ success: false, message: '视频ID无效' });
        }
        const video = await dbGetAsync('SELECT id FROM short_videos WHERE id=?', [videoId]);
        if (!video) return res.status(404).json({ success: false, message: '视频不存在' });

        const favored = await dbGetAsync(
            'SELECT id FROM short_video_favorites WHERE video_id=? AND user_id=?',
            [videoId, currentUser.id]
        );
        if (favored) {
            await dbRunAsync('DELETE FROM short_video_favorites WHERE id=?', [favored.id]);
        } else {
            await dbRunAsync(
                'INSERT OR IGNORE INTO short_video_favorites (video_id, user_id) VALUES (?, ?)',
                [videoId, currentUser.id]
            );
        }
        const countRow = await dbGetAsync(
            'SELECT COUNT(*) AS total FROM short_video_favorites WHERE video_id=?',
            [videoId]
        );
        res.json({ success: true, favorited: !favored, favoriteCount: countRow?.total || 0 });
    } catch (err) {
        res.status(500).json({ success: false, message: '收藏失败' });
    }
});

app.get('/api/shortVideos/:id/comments', async (req, res) => {
    try {
        const videoId = Number(req.params.id);
        if (!Number.isFinite(videoId) || videoId <= 0) {
            return res.status(400).json({ success: false, message: '视频ID无效' });
        }
        const { page, pageSize, offset } = parsePageParams(req, 20, 50);
        const rows = await dbAllAsync(
            `SELECT c.id, c.content, c.created_at, c.user_id, u.username, u.nickname
             FROM short_video_comments c
             JOIN users u ON u.id = c.user_id
             WHERE c.video_id=?
             ORDER BY c.id DESC
             LIMIT ? OFFSET ?`,
            [videoId, pageSize, offset]
        );
        const totalRow = await dbGetAsync(
            'SELECT COUNT(*) AS total FROM short_video_comments WHERE video_id=?',
            [videoId]
        );
        res.json({
            success: true,
            page,
            pageSize,
            total: totalRow?.total || 0,
            rows: rows || []
        });
    } catch (err) {
        res.status(500).json({ success: false, message: '评论加载失败' });
    }
});

app.post('/api/shortVideos/:id/comments', async (req, res) => {
    try {
        const currentUser = await getCurrentFrontUser(req);
        if (!currentUser) return res.status(401).json({ success: false, message: '未登录' });
        const videoId = Number(req.params.id);
        if (!Number.isFinite(videoId) || videoId <= 0) {
            return res.status(400).json({ success: false, message: '视频ID无效' });
        }
        const content = String(req.body.content || '').trim();
        if (!content) return res.status(400).json({ success: false, message: '评论内容不能为空' });
        if (content.length > 500) {
            return res.status(400).json({ success: false, message: '评论不能超过500字' });
        }
        const video = await dbGetAsync('SELECT id FROM short_videos WHERE id=?', [videoId]);
        if (!video) return res.status(404).json({ success: false, message: '视频不存在' });

        const commentId = await runWithLastId(
            'INSERT INTO short_video_comments (video_id, user_id, content) VALUES (?, ?, ?)',
            [videoId, currentUser.id, content]
        );
        const comment = await dbGetAsync(
            `SELECT c.id, c.content, c.created_at, c.user_id, u.username, u.nickname
             FROM short_video_comments c
             JOIN users u ON u.id = c.user_id
             WHERE c.id=?`,
            [commentId]
        );
        res.json({ success: true, comment });
    } catch (err) {
        res.status(500).json({ success: false, message: '评论失败' });
    }
});

app.delete('/api/shortVideos/:id', async (req, res) => {
    try {
        const currentUser = await getCurrentFrontUser(req);
        if (!currentUser) return res.status(401).json({ success: false, message: '未登录' });
        const videoId = Number(req.params.id);
        if (!Number.isFinite(videoId) || videoId <= 0) {
            return res.status(400).json({ success: false, message: '视频ID无效' });
        }
        const video = await dbGetAsync('SELECT id, user_id, video_url FROM short_videos WHERE id=?', [videoId]);
        if (!video) return res.status(404).json({ success: false, message: '视频不存在' });

        const canDelete =
            video.user_id === currentUser.id ||
            currentUser.role === 'admin' ||
            currentUser.role === 'super_admin';
        if (!canDelete) {
            return res.status(403).json({ success: false, message: '无权限删除该视频' });
        }

        await dbRunAsync('DELETE FROM short_video_likes WHERE video_id=?', [videoId]);
        await dbRunAsync('DELETE FROM short_video_favorites WHERE video_id=?', [videoId]);
        await dbRunAsync('DELETE FROM short_video_comments WHERE video_id=?', [videoId]);
        await dbRunAsync('DELETE FROM short_videos WHERE id=?', [videoId]);

        if (video.video_url) {
            const relPath = String(video.video_url).replace(/^\/+/, '');
            const absPath = path.join(__dirname, relPath);
            fs.unlink(absPath, () => {});
        }
        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ success: false, message: '删除失败' });
    }
});

app.delete('/api/shortVideos/comments/:commentId', async (req, res) => {
    try {
        const currentUser = await getCurrentFrontUser(req);
        if (!currentUser) return res.status(401).json({ success: false, message: '未登录' });
        const commentId = Number(req.params.commentId);
        if (!Number.isFinite(commentId) || commentId <= 0) {
            return res.status(400).json({ success: false, message: '评论ID无效' });
        }
        const comment = await dbGetAsync(
            'SELECT id, user_id FROM short_video_comments WHERE id=?',
            [commentId]
        );
        if (!comment) return res.status(404).json({ success: false, message: '评论不存在' });

        const canDelete =
            comment.user_id === currentUser.id ||
            currentUser.role === 'admin' ||
            currentUser.role === 'super_admin';
        if (!canDelete) {
            return res.status(403).json({ success: false, message: '无权限删除该评论' });
        }

        await dbRunAsync('DELETE FROM short_video_comments WHERE id=?', [commentId]);
        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ success: false, message: '删除评论失败' });
    }
});

// ================== 主页统计（公开） ==================
app.get('/api/publicStats', (req, res) => {
    const stats = {};
    db.get('SELECT COUNT(*) AS totalUsers FROM users', [], (err, row) => {
        if (err) return res.status(500).json({ error: '数据库错误' });
        stats.totalUsers = row.totalUsers || 0;
        db.get('SELECT COUNT(*) AS totalProducts FROM products', [], (err2, row2) => {
            if (err2) return res.status(500).json({ error: '数据库错误' });
            stats.totalProducts = row2.totalProducts || 0;
            db.get('SELECT COUNT(*) AS totalComments FROM comments', [], (err3, row3) => {
                if (err3) return res.status(500).json({ error: '数据库错误' });
                stats.totalComments = row3.totalComments || 0;
                db.get(
                    "SELECT COUNT(*) AS todayUsers FROM users WHERE DATE(created_at) = DATE('now','localtime')",
                    [],
                    (err4, row4) => {
                        if (err4) return res.status(500).json({ error: '数据库错误' });
                        stats.todayUsers = row4.todayUsers || 0;
                        stats.serverStartTimestamp = SERVER_START_TIMESTAMP;
                        stats.siteFirstStartTimestamp =
                            Number.isFinite(SITE_FIRST_START_TIMESTAMP) && SITE_FIRST_START_TIMESTAMP > 0
                                ? SITE_FIRST_START_TIMESTAMP
                                : SERVER_START_TIMESTAMP;
                        res.json(stats);
                    }
                );
            });
        });
    });
});

app.get('/api/activeUsersBars', (req, res) => {
    let days = parseInt(req.query.days, 10) || ACTIVE_USER_DAYS_DEFAULT;
    if (days < ACTIVE_USER_DAYS_MIN) days = ACTIVE_USER_DAYS_MIN;
    if (days > ACTIVE_USER_DAYS_MAX) days = ACTIVE_USER_DAYS_MAX;
    db.all(
        `SELECT DATE(sign_date) AS day, COUNT(DISTINCT user_id) AS active
         FROM user_signins
         WHERE DATE(sign_date) >= DATE('now','localtime','-${days - 1} days')
         GROUP BY day
         ORDER BY day ASC`,
        [],
        (err, rows) => {
            if (err) return res.status(500).json({ error: '数据库错误' });
            res.json({ days, rows: rows || [] });
        }
    );
});

// ================== 公告（前台） ==================
app.get('/api/announcements', (req, res) => {
    db.all(
        'SELECT id,title,content,created_at FROM announcements WHERE status="active" ORDER BY id DESC',
        [],
        (err, rows) => {
            if (err) return res.status(500).json({ error: '数据库错误' });
            res.json(rows || []);
        }
    );
});

app.get('/api/announcements/:id', (req, res) => {
    const { id } = req.params;
    db.get(
        'SELECT id,title,content,created_at FROM announcements WHERE id=? AND status="active"',
        [id],
        (err, row) => {
            if (err || !row) return res.status(404).json({ error: '未找到公告' });
            res.json(row);
        }
    );
});

app.get('/api/announcementComments', (req, res) => {
    const { announcementId } = req.query;
    if (!announcementId) return res.status(400).json({ error: '缺少公告ID' });
    db.all(
        `SELECT c.id, c.content, c.created_at, u.username, u.nickname
         FROM announcement_comments c
         JOIN users u ON u.id = c.user_id
         WHERE c.announcement_id=?
         ORDER BY c.id DESC`,
        [announcementId],
        (err, rows) => {
            if (err) return res.status(500).json({ error: '数据库错误' });
            res.json(rows || []);
        }
    );
});

app.post('/api/announcementComments', (req, res) => {
    const username = req.cookies.username;
    if (!username) return res.status(401).json({ success: false, message: '未登录' });
    const { announcementId, content } = req.body;
    if (!announcementId || !content) return res.json({ success: false, message: '内容不能为空' });
    db.get('SELECT id, role, level FROM users WHERE username=?', [username], (err, user) => {
        if (err || !user) return res.json({ success: false, message: '用户不存在' });
        const level = user.level || 0;
        if (user.role === 'user' && level < 30)
            return res.json({ success: false, message: '等级不足，无法留言' });
        db.run(
            'INSERT INTO announcement_comments (announcement_id,user_id,content) VALUES (?,?,?)',
            [announcementId, user.id, String(content).trim()],
            err2 => {
                if (err2) return res.json({ success: false, message: '留言失败' });
                res.json({ success: true });
            }
        );
    });
});

app.get('/api/orders', requirePermission('orders', 'view'), (req, res) => {
    db.all(
        `SELECT id,name,buyer,price,meeting_type,signed_at,is_closed,deadline,created_at,updated_at
         FROM orders
         ORDER BY signed_at DESC, id DESC`,
        [],
        (err, rows) => {
            if (err) return res.status(500).json({ error: '数据库错误' });
            res.json(rows || []);
        }
    );
});

app.post('/api/orders', requirePermission('orders', 'edit'), (req, res) => {
    let { name, buyer, price, meeting_type, signed_time, is_closed, deadline } = req.body || {};
    name = String(name || '').trim();
    if (!name) return res.json({ success: false, message: '订单名称不能为空' });
    const buyerClean = String(buyer || '').trim();
    const meetingType = (meeting_type || '面谈').trim();
    const priceNum = parseFloat(price) || 0;
    const closed = Boolean(Number(is_closed));
    const signedAt = signed_time ? String(signed_time).trim() : new Date().toISOString();
    const finalDeadline = closed ? (String(deadline || '').trim() || 'none') : 'none';
    db.run(
        'INSERT INTO orders (name,buyer,price,meeting_type,signed_at,is_closed,deadline) VALUES (?,?,?,?,?,?,?)',
        [name, buyerClean, priceNum, meetingType, signedAt, closed ? 1 : 0, finalDeadline],
        function (err) {
            if (err) return res.json({ success: false, message: '创建失败' });
            logAdmin(req, 'create_order', `order_id=${this.lastID}, name=${name}`);
            res.json({ success: true, message: '创建成功' });
        }
    );
});

app.post('/api/orders/update', requirePermission('orders', 'edit'), (req, res) => {
    const { id } = req.body || {};
    if (!id) return res.json({ success: false, message: '缺少订单ID' });
    let { name, buyer, price, meeting_type, signed_time, is_closed, deadline } = req.body || {};
    name = String(name || '').trim();
    if (!name) return res.json({ success: false, message: '订单名称不能为空' });
    const buyerClean = String(buyer || '').trim();
    const meetingType = (meeting_type || '面谈').trim();
    const priceNum = parseFloat(price) || 0;
    const closed = Boolean(Number(is_closed));
    const signedAt = signed_time ? String(signed_time).trim() : new Date().toISOString();
    const finalDeadline = closed ? (String(deadline || '').trim() || 'none') : 'none';
    db.run(
        'UPDATE orders SET name=?,buyer=?,price=?,meeting_type=?,signed_at=?,is_closed=?,deadline=?,updated_at=datetime("now","localtime") WHERE id=?',
        [name, buyerClean, priceNum, meetingType, signedAt, closed ? 1 : 0, finalDeadline, id],
        err => {
            if (err) return res.json({ success: false, message: '更新失败' });
            logAdmin(req, 'edit_order', `order_id=${id}`);
            res.json({ success: true, message: '更新成功' });
        }
    );
});

app.post('/api/orders/delete', requirePermission('orders', 'edit'), (req, res) => {
    const { id } = req.body || {};
    if (!id) return res.json({ success: false, message: '缺少订单ID' });
    db.run('DELETE FROM orders WHERE id=?', [id], function (err) {
        if (err) return res.json({ success: false, message: '删除失败' });
        logAdmin(req, 'delete_order', `order_id=${id}`);
        res.json({ success: true, message: '删除成功' });
    });
});

// ================== 通勤（员工端） ==================
function formatLocalDate(d = new Date()) {
    const y = d.getFullYear();
    const m = String(d.getMonth() + 1).padStart(2, '0');
    const day = String(d.getDate()).padStart(2, '0');
    return `${y}-${m}-${day}`;
}

function formatLocalTimeHM(d = new Date()) {
    const hh = String(d.getHours()).padStart(2, '0');
    const mm = String(d.getMinutes()).padStart(2, '0');
    return `${hh}:${mm}`;
}

function isValidTimeHM(v) {
    return typeof v === 'string' && /^([01]\d|2[0-3]):[0-5]\d$/.test(v);
}

function isTimeInRange(nowHM, startHM, endHM) {
    if (!isValidTimeHM(nowHM) || !isValidTimeHM(startHM) || !isValidTimeHM(endHM)) return false;
    return startHM <= nowHM && nowHM <= endHM;
}

function isValidDateStr(v) {
    return typeof v === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(v);
}

function isValidMonthStr(v) {
    return typeof v === 'string' && /^\d{4}-\d{2}$/.test(v);
}

function isWeekend(dateStr) {
    if (!isValidDateStr(dateStr)) return false;
    const [y, m, d] = dateStr.split('-').map(n => parseInt(n, 10));
    const dt = new Date(y, m - 1, d);
    const dow = dt.getDay();
    return dow === 0 || dow === 6;
}

function parseDateStr(dateStr) {
    if (!isValidDateStr(dateStr)) return null;
    const [y, m, d] = dateStr.split('-').map(n => parseInt(n, 10));
    return new Date(y, m - 1, d);
}

function addDays(dateStr, delta) {
    const dt = parseDateStr(dateStr);
    if (!dt) return null;
    dt.setDate(dt.getDate() + delta);
    return formatLocalDate(dt);
}

function getMonthRange(monthStr) {
    const now = new Date();
    const target = isValidMonthStr(monthStr)
        ? monthStr
        : `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}`;
    const [y, m] = target.split('-').map(n => parseInt(n, 10));
    const first = new Date(y, m - 1, 1);
    const next = new Date(y, m, 1);
    const last = new Date(next.getTime() - 24 * 60 * 60 * 1000);
    const start = formatLocalDate(first);
    const end = formatLocalDate(last);
    return { month: target, start, end };
}

function buildMonthDays(monthStr) {
    const { month } = getMonthRange(monthStr);
    const [y, m] = month.split('-').map(n => parseInt(n, 10));
    const first = new Date(y, m - 1, 1);
    const next = new Date(y, m, 1);
    const days = [];
    for (let d = new Date(first); d < next; d.setDate(d.getDate() + 1)) {
        days.push(formatLocalDate(d));
    }
    return { month, days };
}

function requireEmployeeLike(req, res, next) {
    const role = req.currentUser?.role;
    if (role === 'employee' || role === 'admin' || role === 'super_admin') return next();
    return res.status(403).json({ success: false, message: '权限不足' });
}

app.get('/api/adminUsers', requireLogin, requireEmployeeLike, async (req, res) => {
    try {
        const rows = await dbAllAsync(
            `SELECT id, username, nickname, role
             FROM users
             WHERE role IN ('admin','super_admin')
             ORDER BY CASE role WHEN 'super_admin' THEN 0 ELSE 1 END, id ASC`,
            []
        );
        res.json(rows || []);
    } catch (err) {
        res.status(500).json({ error: '数据库错误' });
    }
});

async function getCommuteTodayContext(userId) {
    const today = formatLocalDate(new Date());
    const nowHM = formatLocalTimeHM(new Date());
    const weekend = isWeekend(today);
    const holiday = await dbGetAsync('SELECT date,name FROM commute_holidays WHERE date=?', [today]);
    const holidayName = holiday?.name || '';
    const isWorkday = !weekend && !holidayName;

    const approved = await dbGetAsync(
        `SELECT id, start_date, end_date, start_time, end_time, status, decided_by, decided_at
         FROM commute_exempt_requests
         WHERE user_id=? AND status='approved' AND start_date<=? AND end_date>=?
         ORDER BY decided_at DESC, id DESC
         LIMIT 1`,
        [userId, today, today]
    );
    const pending = await dbGetAsync(
        `SELECT id, start_date, end_date, start_time, end_time, status
         FROM commute_exempt_requests
         WHERE user_id=? AND status='pending' AND start_date<=? AND end_date>=?
         ORDER BY created_at DESC, id DESC
         LIMIT 1`,
        [userId, today, today]
    );
    const checkin = await dbGetAsync(
        'SELECT id, checkin_at FROM commute_logs WHERE user_id=? AND date=?',
        [userId, today]
    );

    const approvedActiveNow = approved
        ? (!approved.start_time && !approved.end_time)
            ? true
            : isTimeInRange(nowHM, approved.start_time || '', approved.end_time || '')
        : false;

    const pendingActiveNow = pending
        ? (!pending.start_time && !pending.end_time)
            ? true
            : isTimeInRange(nowHM, pending.start_time || '', pending.end_time || '')
        : false;

    return {
        today,
        nowHM,
        weekend,
        holidayName,
        isWorkday,
        approvedExempt: approved || null,
        approvedActiveNow,
        pendingExempt: pending || null,
        pendingActiveNow,
        checkin: checkin || null
    };
}

app.get('/api/commute/today', requireLogin, requireEmployeeLike, async (req, res) => {
    try {
        const ctx = await getCommuteTodayContext(req.currentUser.id);
        const hasActiveExemptNow = Boolean(ctx.approvedExempt && ctx.approvedActiveNow);
        const needsCheckin = Boolean(ctx.isWorkday && !ctx.checkin && !hasActiveExemptNow);
        res.json({
            success: true,
            today: ctx.today,
            isWorkday: ctx.isWorkday,
            weekend: ctx.weekend,
            holidayName: ctx.holidayName,
            needsCheckin,
            nowHM: ctx.nowHM,
            checkinAt: ctx.checkin?.checkin_at || null,
            approvedExempt: ctx.approvedExempt,
            approvedActiveNow: ctx.approvedActiveNow,
            pendingExempt: ctx.pendingExempt
        });
    } catch (err) {
        res.status(500).json({ success: false, message: '数据库错误' });
    }
});

app.post('/api/commute/checkin', requireLogin, requireEmployeeLike, async (req, res) => {
    try {
        const ctx = await getCommuteTodayContext(req.currentUser.id);
        if (!ctx.isWorkday) {
            const reason = ctx.weekend ? 'weekend' : 'holiday';
            return res.json({ success: true, reason, checkinAt: null });
        }
        if (ctx.checkin) {
            return res.json({ success: true, reason: 'already', checkinAt: ctx.checkin.checkin_at });
        }
        await dbRunAsync(
            `INSERT OR IGNORE INTO commute_logs (user_id,date,checkin_at)
             VALUES (?,?,datetime('now','localtime'))`,
            [req.currentUser.id, ctx.today]
        );
        const row = await dbGetAsync(
            'SELECT checkin_at FROM commute_logs WHERE user_id=? AND date=?',
            [req.currentUser.id, ctx.today]
        );
        res.json({ success: true, reason: 'checked_in', checkinAt: row?.checkin_at || null });
    } catch (err) {
        res.status(500).json({ success: false, message: '签到失败' });
    }
});

app.get('/api/commute/records', requireLogin, requireEmployeeLike, async (req, res) => {
    try {
        const monthStr = String(req.query.month || '').trim();
        const range = getMonthRange(monthStr);
        const { days } = buildMonthDays(range.month);
        const userId = req.currentUser.id;
        const today = formatLocalDate(new Date());

        const [logRows, holidayRows, reqRows] = await Promise.all([
            dbAllAsync(
                'SELECT date, checkin_at FROM commute_logs WHERE user_id=? AND date BETWEEN ? AND ?',
                [userId, range.start, range.end]
            ),
            dbAllAsync('SELECT date, name FROM commute_holidays WHERE date BETWEEN ? AND ?', [range.start, range.end]),
            dbAllAsync(
                `SELECT id, start_date, end_date, start_time, end_time, status, target_admin_id, decided_by, decided_at, created_at
                 FROM commute_exempt_requests
                 WHERE user_id=? AND start_date<=? AND end_date>=?
                 ORDER BY id DESC`,
                [userId, range.end, range.start]
            )
        ]);

        const logMap = new Map((logRows || []).map(r => [r.date, r.checkin_at]));
        const holidayMap = new Map((holidayRows || []).map(r => [r.date, r.name || '']));
        const approved = (reqRows || []).filter(r => r.status === 'approved');
        const pending = (reqRows || []).filter(r => r.status === 'pending');

        function findCover(list, date) {
            return list.find(r => r.start_date <= date && r.end_date >= date) || null;
        }

        const records = days.map(date => {
            const weekend = isWeekend(date);
            const holidayName = holidayMap.get(date) || '';
            const isWorkday = !weekend && !holidayName;
            const checkinAt = logMap.get(date) || null;
            const approvedReq = findCover(approved, date);
            const pendingReq = approvedReq ? null : findCover(pending, date);

            let status = 'future';
            let note = '';
            if (!isWorkday) {
                status = weekend ? 'weekend' : 'holiday';
                note = holidayName || '';
            } else if (approvedReq) {
                status = 'exempt';
                note = `${approvedReq.start_date} ~ ${approvedReq.end_date}${approvedReq.start_time && approvedReq.end_time ? ` (${approvedReq.start_time}-${approvedReq.end_time})` : ''}`;
            } else if (checkinAt) {
                status = 'checked_in';
            } else if (pendingReq) {
                status = 'pending';
                note = `${pendingReq.start_date} ~ ${pendingReq.end_date}${pendingReq.start_time && pendingReq.end_time ? ` (${pendingReq.start_time}-${pendingReq.end_time})` : ''}`;
            } else if (date > today) {
                status = 'future';
            } else {
                status = 'missed';
            }

            return {
                date,
                status,
                isWorkday,
                holidayName,
                checkinAt,
                note,
                request: approvedReq || pendingReq
                    ? {
                          id: (approvedReq || pendingReq).id,
                          status: (approvedReq || pendingReq).status,
                          start_date: (approvedReq || pendingReq).start_date,
                          end_date: (approvedReq || pendingReq).end_date
                      }
                    : null
            };
        });

        res.json({ success: true, month: range.month, records });
    } catch (err) {
        res.status(500).json({ success: false, message: '数据库错误' });
    }
});

app.post('/api/commute/exemptRequests', requireLogin, requireEmployeeLike, async (req, res) => {
    try {
        const userId = req.currentUser.id;
        const targetAdminId = parseInt(req.body?.target_admin_id, 10);
        const startDate = String(req.body?.start_date || '').trim();
        const endDate = String(req.body?.end_date || '').trim();
        const startTimeRaw = String(req.body?.start_time || '').trim();
        const endTimeRaw = String(req.body?.end_time || '').trim();
        const reason = String(req.body?.reason || '').trim();

        if (!targetAdminId) return res.json({ success: false, message: '缺少管理员' });
        if (!isValidDateStr(startDate) || !isValidDateStr(endDate) || startDate > endDate) {
            return res.json({ success: false, message: '日期不合法' });
        }
        const hasTime = Boolean(startTimeRaw || endTimeRaw);
        let startTime = null;
        let endTime = null;
        if (hasTime) {
            if (!startTimeRaw || !endTimeRaw) return res.json({ success: false, message: '时间不完整' });
            if (!isValidTimeHM(startTimeRaw) || !isValidTimeHM(endTimeRaw) || startTimeRaw > endTimeRaw) {
                return res.json({ success: false, message: '时间不合法' });
            }
            startTime = startTimeRaw;
            endTime = endTimeRaw;
        }
        if (!reason) return res.json({ success: false, message: '原因不能为空' });

        const adminRow = await dbGetAsync(
            `SELECT id FROM users WHERE id=? AND role IN ('admin','super_admin')`,
            [targetAdminId]
        );
        if (!adminRow) return res.json({ success: false, message: '管理员不存在' });

        const id = await runWithLastId(
            `INSERT INTO commute_exempt_requests (user_id,target_admin_id,start_date,end_date,start_time,end_time,reason,status)
             VALUES (?,?,?,?,?,?,?,'pending')`,
            [userId, targetAdminId, startDate, endDate, startTime, endTime, reason]
        );
        res.json({ success: true, id });
    } catch (err) {
        res.status(500).json({ success: false, message: '提交失败' });
    }
});

// ================== 用户搜索（提醒谁看） ================== 
app.get('/api/userSearch', (req, res) => {
    const username = req.cookies.username;
    if (!username) return res.status(401).json({ error: '未登录' });
    const q = String(req.query.q || '').trim();
    if (!q) return res.json([]);
    db.all(
        `SELECT username, nickname
         FROM users
         WHERE username LIKE ? OR nickname LIKE ?
         ORDER BY id DESC
         LIMIT 10`,
        [`%${q}%`, `%${q}%`],
        (err, rows) => {
            if (err) return res.status(500).json({ error: '数据库错误' });
            res.json(rows || []);
        }
    );
});

// ================== 聊天模块 ==================
app.get('/api/chat/rooms', requireLogin, async (req, res) => {
    try {
        const userId = req.currentUser.id;
        const rooms = await dbAllAsync(
            `SELECT r.id, r.name, r.is_group, r.created_at,
                    ru.username AS creator
             FROM chat_rooms r
             JOIN chat_room_members m ON m.room_id = r.id
             LEFT JOIN users ru ON ru.id = r.created_by
             WHERE m.user_id=?
             ORDER BY r.created_at DESC`,
            [userId]
        );
        const roomIds = rooms.map(r => r.id);
        const memberMap = await getRoomMembersMap(roomIds);
        const output = [];
        for (const room of rooms) {
            const last = await dbGetAsync(
                `SELECT m.id, m.room_id, m.sender_id, m.type, m.content, m.file_path, m.file_name, m.created_at,
                        u.username
                 FROM chat_messages m
                 LEFT JOIN users u ON u.id = m.sender_id
                 WHERE m.room_id=?
                 ORDER BY m.id DESC
                 LIMIT 1`,
                [room.id]
            );
            output.push({
                id: room.id,
                name: room.name,
                is_group: Boolean(room.is_group),
                createdAt: room.created_at,
                members: memberMap.get(room.id) || [],
                lastMessage: last
                    ? {
                          id: last.id,
                          sender_id: last.sender_id,
                          username: last.username,
                          type: last.type,
                          content: last.content,
                          file_name: last.file_name,
                          file_path: last.file_path,
                          created_at: last.created_at
                      }
                    : null
            });
        }
        res.json(output);
    } catch (err) {
        res.status(500).json({ error: '无法加载聊天房间' });
    }
});

app.post('/api/chat/rooms', requireLogin, async (req, res) => {
    const currentUser = req.currentUser;
    const payload = req.body || {};
    const rawMembers = payload.memberUsernames || [];
    let members = [];
    if (Array.isArray(rawMembers)) {
        members = rawMembers;
    } else if (typeof rawMembers === 'string') {
        members = rawMembers.split(',').map(u => u.trim());
    }
    const usernameSet = new Set(
        members
            .map(u => (typeof u === 'string' ? u.trim() : ''))
            .filter(Boolean)
    );
    usernameSet.add(currentUser.username);
    const usernames = Array.from(usernameSet);
    if (usernames.length < 2) {
        return res.json({ success: false, message: '需要至少两位成员' });
    }
    const placeholders = usernames.map(() => '?').join(',');
    try {
        const userRows = await dbAllAsync(
            `SELECT id, username, nickname
             FROM users
             WHERE username IN (${placeholders})`,
            usernames
        );
        if (userRows.length !== usernames.length) {
            const existing = new Set(userRows.map(u => u.username));
            const missing = usernames.filter(name => !existing.has(name));
            return res.json({ success: false, message: `用户不存在：${missing.join(',')}` });
        }
        const isGroup = userRows.length >= 3;
        const friend = userRows.find(u => u.username !== currentUser.username);
        const safeName = (payload.name && String(payload.name).trim()) || (isGroup ? '新建群聊' : `与${friend?.username || friend?.nickname || '联系人'}的聊天`);
        const roomId = await runWithLastId(
            'INSERT INTO chat_rooms (name,is_group,created_by) VALUES (?,?,?)',
            [safeName, isGroup ? 1 : 0, currentUser.id]
        );
        await Promise.all(
            userRows.map(row =>
                dbRunAsync('INSERT OR IGNORE INTO chat_room_members (room_id,user_id) VALUES (?,?)', [
                    roomId,
                    row.id
                ])
            )
        );
        const membersMap = await getRoomMembersMap([roomId]);
        res.json({
            success: true,
            room: {
                id: roomId,
                name: safeName,
                is_group: isGroup,
                members: membersMap.get(roomId) || []
            }
        });
    } catch (err) {
        res.status(500).json({ success: false, message: '创建失败' });
    }
});

app.get('/api/chat/rooms/:roomId/messages', requireLogin, async (req, res) => {
    const roomId = Number(req.params.roomId);
    if (!roomId) return res.status(400).json({ error: '缺少房间ID' });
    try {
        await ensureRoomMember(roomId, req.currentUser.id);
        const limit = Math.min(400, Math.max(20, parseInt(req.query.limit, 10) || 200));
        const rows = await dbAllAsync(
            `SELECT m.id, m.sender_id, m.type, m.content, m.file_path, m.file_name, m.created_at,
                    u.username
             FROM chat_messages m
             JOIN users u ON u.id = m.sender_id
             WHERE m.room_id=?
             ORDER BY m.id ASC
             LIMIT ?`,
            [roomId, limit]
        );
        res.json(rows || []);
    } catch (err) {
        res.status(403).json({ error: '无权查看此房间' });
    }
});

app.post('/api/chat/rooms/:roomId/messages', requireLogin, upload.single('file'), async (req, res) => {
    const roomId = Number(req.params.roomId);
    if (!roomId) return res.status(400).json({ success: false, message: '缺少房间ID' });
    try {
        await ensureRoomMember(roomId, req.currentUser.id);
    } catch {
        return res.status(403).json({ success: false, message: '无权发送此房间消息' });
    }
    const content = String(req.body.content || '').trim();
    const file = req.file;
    if (!content && !file) {
        return res.status(400).json({ success: false, message: '请输入内容或上传附件' });
    }
    const type = file ? 'file' : 'text';
    const filePath = file ? '/uploads/' + file.filename : null;
    const fileName = file ? file.originalname : null;
    try {
        const messageId = await runWithLastId(
            'INSERT INTO chat_messages (room_id,sender_id,type,content,file_path,file_name) VALUES (?,?,?,?,?,?)',
            [roomId, req.currentUser.id, type, content || '', filePath, fileName]
        );
        res.json({
            success: true,
            message: {
                id: messageId,
                room_id: roomId,
                sender_id: req.currentUser.id,
                username: req.currentUser.username,
                type,
                content,
                file_path: filePath,
                file_name: fileName,
                created_at: new Date().toISOString()
            }
        });
    } catch (err) {
        res.status(500).json({ success: false, message: '发送失败' });
    }
});

app.post('/api/chat/rooms/:roomId/members', requireLogin, async (req, res) => {
    const roomId = Number(req.params.roomId);
    const targetName = String(req.body.username || '').trim();
    if (!roomId || !targetName) return res.json({ success: false, message: '缺少房间或用户名' });
    try {
        await ensureRoomMember(roomId, req.currentUser.id);
        const user = await dbGetAsync('SELECT id FROM users WHERE username=?', [targetName]);
        if (!user) return res.json({ success: false, message: '用户不存在' });
        await dbRunAsync('INSERT OR IGNORE INTO chat_room_members (room_id,user_id) VALUES (?,?)', [
            roomId,
            user.id
        ]);
        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ success: false, message: '添加失败' });
    }
});

// ================== 前台发布产品（等级>=10或管理员） ==================
app.post('/api/publicAddProduct', upload.single('image'), (req, res) => {
    const username = req.cookies.username;
    if (!username) return res.status(401).json({ success: false, message: '未登录' });

    db.get('SELECT id, role, level FROM users WHERE username=?', [username], (err, user) => {
        if (err || !user) return res.json({ success: false, message: '用户不存在' });
        const canPost =
            user.role === 'admin' ||
            user.role === 'super_admin' ||
            (user.role === 'user' && (user.level || 0) >= 10);
        if (!canPost) return res.json({ success: false, message: '等级不足，无法发布' });

        const { title, description, price, remind_to } = req.body;
        if (!title || !String(title).trim())
            return res.json({ success: false, message: '标题不能为空' });

        const priceValue = Number(price);
        const safePrice = Number.isFinite(priceValue) ? priceValue : 0;
        const imagePath = req.file ? '/uploads/' + req.file.filename : '';

        db.run(
            'INSERT INTO products (title,description,image,price,created_by,remind_to,display_order) VALUES (?,?,?,?,?,?,?)',
            [String(title).trim(), String(description || ''), imagePath, safePrice, user.id, String(remind_to || ''), Date.now()],
            err2 => {
                if (err2) return res.json({ success: false, message: '发布失败' });
                logAdmin(req, 'public_add_product', `title=${title}`);
                res.json({ success: true, message: '发布成功' });
            }
        );
    });
});

app.get('/api/products/:id', (req, res) => {
    const { id } = req.params;
    db.get(
        `SELECT p.id, p.title, p.description, p.image, p.price, p.remind_to,
                u.username AS author
         FROM products p
         LEFT JOIN users u ON u.id = p.created_by
         WHERE p.id=?`,
        [id],
        (err, row) => {
            if (err || !row) return res.status(404).json({ error: '未找到产品' });
            res.json(row);
        }
    );
});

app.get('/api/comments', (req, res) => {
    const { productId } = req.query;
    if (!productId) return res.status(400).json({ error: '缺少产品ID' });
    db.all(
        `SELECT c.id, c.content, c.rating, c.remind_to, c.created_at, u.username, u.nickname
         FROM comments c
         JOIN users u ON c.user_id = u.id
         WHERE c.product_id=?
         ORDER BY c.id DESC`,
        [productId],
        (err, rows) => {
            if (err) return res.status(500).json({ error: '数据库错误' });
            res.json(rows || []);
        }
    );
});

app.post('/api/comments', (req, res) => {
    const username = req.cookies.username;
    if (!username) return res.status(401).json({ success: false, message: '未登录' });

    const { productId, content, rating, remind_to } = req.body;
    if (!productId || !content) return res.json({ success: false, message: '内容不能为空' });
    const ratingNum = Math.max(1, Math.min(5, Number(rating) || 5));

    db.get('SELECT id, role, level FROM users WHERE username=?', [username], (err, user) => {
        if (err || !user) return res.json({ success: false, message: '用户不存在' });

        const level = user.level || 0;
        if (user.role === 'user' && level <= 10)
            return res.json({ success: false, message: '等级不足，无法评论' });

        db.run(
            'INSERT INTO comments (product_id,user_id,content,rating,remind_to) VALUES (?,?,?,?,?)',
            [productId, user.id, String(content).trim(), ratingNum, String(remind_to || '')],
            err3 => {
                if (err3) return res.json({ success: false, message: '评论失败' });
                res.json({ success: true });
            }
        );
    });
});

app.post('/api/signin', (req, res) => {
    const username = req.cookies.username;
    if (!username) return res.status(401).json({ success: false, message: '未登录' });

    db.get('SELECT id, level FROM users WHERE username=?', [username], (err, user) => {
        if (err || !user) return res.json({ success: false, message: '用户不存在' });
        const today = new Date();
        const yyyy = today.getFullYear();
        const mm = String(today.getMonth() + 1).padStart(2, '0');
        const dd = String(today.getDate()).padStart(2, '0');
        const signDate = `${yyyy}-${mm}-${dd}`;

        db.run(
            'INSERT OR IGNORE INTO user_signins (user_id, sign_date) VALUES (?,?)',
            [user.id, signDate],
            function (err2) {
                if (err2) return res.json({ success: false, message: '签到失败' });
                const isNew = this.changes === 1;
                const newLevel = isNew ? (user.level || 0) + 1 : (user.level || 0);

                if (isNew) {
                    db.run('UPDATE users SET level=? WHERE id=?', [newLevel, user.id]);
                    db.run(
                        'INSERT INTO user_level_logs (user_id, old_level, new_level, delta, reason) VALUES (?,?,?,?,?)',
                        [user.id, user.level || 0, newLevel, 1, 'signin']
                    );
                }

                const info = calcLevelInfo(newLevel);
                res.json({
                    success: true,
                    signedToday: !isNew,
                    level: newLevel,
                    nextLevel: info.next,
                    remaining: info.remaining,
                    progress: info.progress
                });
            }
        );
    });
});

app.get('/api/signinCalendar', (req, res) => {
    const username = req.cookies.username;
    if (!username) return res.status(401).json({ success: false, message: '未登录' });

    const year = Number(req.query.year);
    const month = Number(req.query.month);
    if (!Number.isInteger(year) || !Number.isInteger(month) || year < 2000 || year > 2100 || month < 1 || month > 12) {
        return res.status(400).json({ success: false, message: '日期参数不合法' });
    }

    db.get('SELECT id FROM users WHERE username=?', [username], (err, user) => {
        if (err || !user) return res.status(500).json({ success: false, message: '用户不存在' });

        const monthStart = `${year}-${pad2(month)}-01`;
        const monthEndDate = new Date(year, month, 0);
        const monthEnd = `${year}-${pad2(month)}-${pad2(monthEndDate.getDate())}`;
        const todayKey = toDateKey(new Date());

        db.all(
            'SELECT sign_date FROM user_signins WHERE user_id=? AND sign_date BETWEEN ? AND ? ORDER BY sign_date ASC',
            [user.id, monthStart, monthEnd],
            (err2, monthRows) => {
                if (err2) return res.status(500).json({ success: false, message: '签到数据读取失败' });
                const signedDates = (monthRows || []).map(row => row.sign_date).filter(Boolean);
                const monthCount = signedDates.length;

                db.all(
                    'SELECT sign_date FROM user_signins WHERE user_id=? ORDER BY sign_date ASC',
                    [user.id],
                    (err3, allRows) => {
                        if (err3) return res.status(500).json({ success: false, message: '签到数据读取失败' });
                        const allDates = (allRows || []).map(row => row.sign_date).filter(Boolean);
                        const signedSet = new Set(allDates);

                        let longestStreak = 0;
                        let tempStreak = 0;
                        let prev = '';
                        for (const key of allDates) {
                            if (!prev) {
                                tempStreak = 1;
                            } else {
                                const diff = Math.round((dateKeyToUtcMs(key) - dateKeyToUtcMs(prev)) / (24 * 60 * 60 * 1000));
                                tempStreak = diff === 1 ? tempStreak + 1 : 1;
                            }
                            prev = key;
                            if (tempStreak > longestStreak) longestStreak = tempStreak;
                        }

                        let anchor = '';
                        if (signedSet.has(todayKey)) {
                            anchor = todayKey;
                        } else if (allDates.length > 0) {
                            anchor = allDates[allDates.length - 1];
                        }
                        let currentStreak = 0;
                        while (anchor && signedSet.has(anchor)) {
                            currentStreak += 1;
                            anchor = addDaysToDateKey(anchor, -1);
                        }

                        res.json({
                            success: true,
                            year,
                            month,
                            today: todayKey,
                            signedDates,
                            stats: {
                                monthCount,
                                currentStreak,
                                longestStreak
                            }
                        });
                    }
                );
            }
        );
    });
});

// ================== 登录 / 注册 ==================
app.post('/register', (req, res) => {
    let { username, email, phone, password } = req.body;
    username = username?.trim();
    password = password?.trim();
    if (!username || !password)
        return res.json({ success: false, error: '用户名或密码不能为空' });

    getSecuritySettings(sec => {
        if (password.length < (sec.min_password_len || 6)) {
            return res.json({ success: false, error: `密码至少 ${sec.min_password_len || 6} 位` });
        }
        db.get('SELECT id FROM users WHERE username=?', [username], (err, row) => {
            if (err) return res.status(500).json({ success: false, error: '服务器错误' });
            if (row) return res.json({ success: false, error: '用户名已存在' });

            const hash = bcrypt.hashSync(password, 10);
            db.run(
                'INSERT INTO users (username,email,phone,password,role) VALUES (?,?,?,?,?)',
                [username, email, phone, hash, 'user'],
                err => {
                    if (err) return res.status(500).json({ success: false, error: '注册失败' });
                    res.json({ success: true });
                }
            );
        });
    });
});

app.post('/login', (req, res) => {
    let { username, password } = req.body;
    username = username?.trim();
    password = password?.trim();
    if (!username || !password)
        return res.json({ success: false, error: '用户名或密码不能为空' });

    const ip = getClientIp(req);
    getSecuritySettings(sec => {
        const whitelist = (sec.ip_whitelist || '').split(',').map(s => s.trim()).filter(Boolean);
        if (whitelist.length > 0 && !whitelist.includes(ip)) {
            return res.json({ success: false, error: '该IP未在白名单内' });
        }

        db.get(
            'SELECT * FROM login_attempts WHERE username=? AND ip=?',
            [username, ip],
            (err, attempt) => {
                if (err) return res.status(500).json({ success: false, error: '服务器错误' });
                if (attempt && attempt.fail_count >= (sec.max_login_attempts || 5)) {
                    const last = new Date(attempt.last_fail || 0).getTime();
                    const now = Date.now();
                    const lockMs = (sec.lock_minutes || 10) * 60 * 1000;
                    if (now - last < lockMs) {
                        return res.json({ success: false, error: '登录失败次数过多，请稍后再试' });
                    }
                }

                db.get('SELECT * FROM users WHERE username=?', [username], (err2, user) => {
                    if (err2) return res.status(500).json({ success: false, error: '服务器错误' });
                    if (!user) {
                        db.run(
                            `INSERT INTO login_attempts (username, ip, fail_count, last_fail)
                             VALUES (?,?,1,datetime("now"))
                             ON CONFLICT(username, ip) DO UPDATE SET
                             fail_count = fail_count + 1,
                             last_fail = datetime("now")`,
                            [username, ip]
                        );
                        return res.json({ success: false, error: '用户名或密码错误' });
                    }

                    const ok = bcrypt.compareSync(password, user.password);
                    if (!ok) {
                        db.run(
                            `INSERT INTO login_attempts (username, ip, fail_count, last_fail)
                             VALUES (?,?,1,datetime("now"))
                             ON CONFLICT(username, ip) DO UPDATE SET
                             fail_count = fail_count + 1,
                             last_fail = datetime("now")`,
                            [username, ip]
                        );
                        return res.json({ success: false, error: '用户名或密码错误' });
                    }

                    db.run('DELETE FROM login_attempts WHERE username=? AND ip=?', [username, ip]);
                    res.cookie('username', username, {
                        httpOnly: true,
                        maxAge: 7 * 24 * 60 * 60 * 1000,
                        sameSite: 'lax',
                        path: '/'
                    });
                    res.json({ success: true });
                });
            }
        );
    });
});

// ================== 管理员后台独立登录（不影响前台 username） ==================
app.post('/admin/login', (req, res) => {
    let { username, password } = req.body;
    username = username?.trim();
    password = password?.trim();
    if (!username || !password) {
        return res.json({ success: false, error: '用户名或密码不能为空' });
    }

    const ip = getClientIp(req);
    getSecuritySettings(sec => {
        const whitelist = (sec.ip_whitelist || '').split(',').map(s => s.trim()).filter(Boolean);
        if (whitelist.length > 0 && !whitelist.includes(ip)) {
            return res.json({ success: false, error: '该IP未在白名单内' });
        }

        db.get(
            'SELECT * FROM login_attempts WHERE username=? AND ip=?',
            [username, ip],
            (err, attempt) => {
                if (err) return res.status(500).json({ success: false, error: '服务器错误' });
                if (attempt && attempt.fail_count >= (sec.max_login_attempts || 5)) {
                    const last = new Date(attempt.last_fail || 0).getTime();
                    const now = Date.now();
                    const lockMs = (sec.lock_minutes || 10) * 60 * 1000;
                    if (now - last < lockMs) {
                        return res.json({ success: false, error: '登录失败次数过多，请稍后再试' });
                    }
                }

                db.get('SELECT * FROM users WHERE username=?', [username], (err2, user) => {
                    if (err2) return res.status(500).json({ success: false, error: '服务器错误' });
                    if (!user) {
                        db.run(
                            `INSERT INTO login_attempts (username, ip, fail_count, last_fail)
                             VALUES (?,?,1,datetime("now"))
                             ON CONFLICT(username, ip) DO UPDATE SET
                             fail_count = fail_count + 1,
                             last_fail = datetime("now")`,
                            [username, ip]
                        );
                        return res.json({ success: false, error: '用户名或密码错误' });
                    }

                    if (user.role !== 'admin' && user.role !== 'super_admin') {
                        return res.status(403).json({ success: false, error: '权限不足' });
                    }

                    const ok = bcrypt.compareSync(password, user.password);
                    if (!ok) {
                        db.run(
                            `INSERT INTO login_attempts (username, ip, fail_count, last_fail)
                             VALUES (?,?,1,datetime("now"))
                             ON CONFLICT(username, ip) DO UPDATE SET
                             fail_count = fail_count + 1,
                             last_fail = datetime("now")`,
                            [username, ip]
                        );
                        return res.json({ success: false, error: '用户名或密码错误' });
                    }

                    db.run('DELETE FROM login_attempts WHERE username=? AND ip=?', [username, ip]);
                    res.cookie('admin_username', username, {
                        httpOnly: true,
                        maxAge: 7 * 24 * 60 * 60 * 1000,
                        sameSite: 'lax',
                        path: '/admin'
                    });
                    res.json({ success: true });
                });
            }
        );
    });
});

app.post('/admin/logout', (req, res) => {
    res.clearCookie('admin_username', { path: '/admin' });
    res.json({ success: true });
});

app.get('/admin/whoami', requireAdmin, (req, res) => {
    res.json({
        username: getAuthUsername(req) || '',
        role: req.userRole || ''
    });
});

app.get('/my', (req, res) => {
    const username = req.cookies.username;
    if (!username) return res.json({});
    db.get(
        'SELECT id,username,email,phone,role,avatar,level FROM users WHERE username=?',
        [username],
        (err, user) => {
            if (err || !user) return res.json({});
            res.json(user);
        }
    );
});

app.post('/my/deleteAccount', (req, res) => {
    const username = req.cookies.username;
    if (!username) return res.json({ success: false, message: '未登录' });
    db.get('SELECT id, role FROM users WHERE username=?', [username], (err, user) => {
        if (err || !user) return res.json({ success: false, message: '服务器错误' });
        if (user.role === 'super_admin')
            return res.json({ success: false, message: '超级管理员账号不能注销' });
        db.run('DELETE FROM users WHERE id=?', [user.id], err2 => {
            if (err2) return res.json({ success: false, message: '注销失败' });
            res.clearCookie('username');
            logAdmin(req, 'self_delete_account', `username=${username}`);
            res.json({ success: true });
        });
    });
});

// ================== 用户管理接口 ==================
app.get('/admin/getUsers', requirePermission('users', 'view'), (req, res) => {
    db.all(
        'SELECT id,username,nickname,email,phone,role,level FROM users',
        [],
        (err, rows) => {
            if (err) return res.json({ error: '数据库错误' });
            res.json(rows);
        }
    );
});

// ================== 人员管理：新增/删除 ==================
app.post('/admin/addUser', requirePermission('users', 'edit'), (req, res) => {
    const username = getAuthUsername(req);

    db.get('SELECT role FROM users WHERE username=?', [username], (err, row) => {
        if (err || !row) return res.json({ success: false, message: '服务器错误' });
        if (row.role !== 'admin' && row.role !== 'super_admin')
            return res.json({ success: false, message: '权限不足' });

        let { username: newUsername, password, nickname, email, phone, role } = req.body;
        newUsername = newUsername?.trim();
        password = password?.trim();
        nickname = nickname?.trim();
        email = email?.trim();
        phone = phone?.trim();

        if (!newUsername || !password)
            return res.json({ success: false, message: '用户名或密码不能为空' });

        getSecuritySettings(sec => {
            if (password.length < (sec.min_password_len || 6)) {
                return res.json({ success: false, message: `密码至少 ${sec.min_password_len || 6} 位` });
            }

            const targetRole = (role || 'user').trim();
            let safeRole = 'user';
            if (row.role === 'super_admin') {
                safeRole = ['user', 'admin', 'employee'].includes(targetRole) ? targetRole : 'user';
            } else if (row.role === 'admin') {
                safeRole = targetRole === 'employee' ? 'employee' : 'user';
            }

            db.get('SELECT id FROM users WHERE username=?', [newUsername], (err, existed) => {
                if (err) return res.json({ success: false, message: '服务器错误' });
                if (existed) return res.json({ success: false, message: '用户名已存在' });

                const hash = bcrypt.hashSync(password, 10);
                db.run(
                    'INSERT INTO users (username,nickname,email,phone,password,role) VALUES (?,?,?,?,?,?)',
                    [newUsername, nickname, email, phone, hash, safeRole],
                    err => {
                        if (err) return res.json({ success: false, message: '添加失败' });
                        logAdmin(req, 'add_user', `username=${newUsername}, role=${safeRole}`);
                        res.json({ success: true, message: '添加成功' });
                    }
                );
            });
        });
    });
});

app.post('/admin/deleteUser', requirePermission('users', 'edit'), (req, res) => {
    const username = getAuthUsername(req);

    db.get('SELECT role FROM users WHERE username=?', [username], (err, row) => {
        if (err || !row) return res.json({ success: false, message: '服务器错误' });
        if (row.role !== 'super_admin')
            return res.json({ success: false, message: '只有超级管理员可以删除人员' });

        const { id } = req.body;
        if (!id) return res.json({ success: false, message: '缺少用户ID' });

        db.get('SELECT username, nickname FROM users WHERE id=?', [id], (err2, u) => {
            if (err2) return res.json({ success: false, message: '服务器错误' });
            db.run('DELETE FROM users WHERE id=?', [id], err => {
                if (err) return res.json({ success: false, message: '删除失败' });
                const name = u?.nickname || u?.username || '';
                logAdmin(req, 'delete_user', `nickname=${name}, user_id=${id}`);
                res.json({ success: true, message: '删除成功' });
            });
        });
    });
});

// ================== 等级异常与修改 ==================
app.get('/admin/levelAnomalies', requirePermission('data', 'view'), (req, res) => {
    const days = Math.max(1, parseInt(req.query.days, 10) || LEVEL_ANOMALY_DEFAULT_DAYS);
    const delta = Math.max(1, parseInt(req.query.delta, 10) || LEVEL_ANOMALY_DEFAULT_DELTA);
    db.all(
        `SELECT l.id, l.user_id, l.old_level, l.new_level, l.delta, l.reason, l.created_at,
                u.username, u.nickname, u.role, u.level AS current_level
         FROM user_level_logs l
         JOIN users u ON u.id = l.user_id
         WHERE (ABS(l.delta) >= ${delta} OR l.delta < 0)
           AND DATE(l.created_at) >= DATE('now','localtime','-${days} day')
         ORDER BY l.created_at DESC`,
        [],
        (err, rows) => {
            if (err) return res.status(500).json({ error: '数据库错误' });
            res.json(rows || []);
        }
    );
});

app.get('/admin/levelAnomalies.csv', requirePermission('data', 'view'), (req, res) => {
    const days = Math.max(1, parseInt(req.query.days, 10) || LEVEL_ANOMALY_DEFAULT_DAYS);
    const delta = Math.max(1, parseInt(req.query.delta, 10) || LEVEL_ANOMALY_DEFAULT_DELTA);
    db.all(
        `SELECT l.id, l.user_id, l.old_level, l.new_level, l.delta, l.reason, l.created_at,
                u.username, u.nickname, u.role, u.level AS current_level
         FROM user_level_logs l
         JOIN users u ON u.id = l.user_id
         WHERE (ABS(l.delta) >= ${delta} OR l.delta < 0)
           AND DATE(l.created_at) >= DATE('now','localtime','-${days} day')
         ORDER BY l.created_at DESC`,
        [],
        (err, rows) => {
            if (err) return res.status(500).json({ error: '数据库错误' });
            const header = ['id','user_id','username','nickname','role','old_level','new_level','delta','reason','current_level','created_at'];
            const lines = [header.join(',')];
            (rows || []).forEach(r => {
                lines.push(header.map(h => csvEscape(r[h])).join(','));
            });
            const csv = lines.join('\n');
            res.setHeader('Content-Type', 'text/csv; charset=utf-8');
            res.setHeader('Content-Disposition', 'attachment; filename="level_anomalies.csv"');
            res.send('\uFEFF' + csv);
            logAdmin(req, 'export_level_anomalies_csv', `days=${days},delta=${delta}`);
        }
    );
});

app.get('/admin/levelAnomalies.xlsx', requirePermission('data', 'view'), (req, res) => {
    const days = Math.max(1, parseInt(req.query.days, 10) || LEVEL_ANOMALY_DEFAULT_DAYS);
    const delta = Math.max(1, parseInt(req.query.delta, 10) || LEVEL_ANOMALY_DEFAULT_DELTA);
    db.all(
        `SELECT l.id, l.user_id, l.old_level, l.new_level, l.delta, l.reason, l.created_at,
                u.username, u.nickname, u.role, u.level AS current_level
         FROM user_level_logs l
         JOIN users u ON u.id = l.user_id
         WHERE (ABS(l.delta) >= ${delta} OR l.delta < 0)
           AND DATE(l.created_at) >= DATE('now','localtime','-${days} day')
         ORDER BY l.created_at DESC`,
        [],
        (err, rows) => {
            if (err) return res.status(500).json({ error: '数据库错误' });
            sendXlsx(res, rows || [], 'level_anomalies', 'level_anomalies.xlsx');
            logAdmin(req, 'export_level_anomalies_xlsx', `days=${days},delta=${delta}`);
        }
    );
});

app.post('/admin/updateUserLevel', requireSuperAdmin, requirePermission('users', 'edit'), (req, res) => {
    const { userId, level } = req.body;
    const newLevel = Math.max(0, parseInt(level, 10) || 0);
    if (!userId) return res.json({ success: false, message: '缺少用户ID' });

    const operatorName = getAuthUsername(req);
    db.get('SELECT id FROM users WHERE username=?', [operatorName], (err, op) => {
        const operatorId = op?.id || null;
        db.get('SELECT level FROM users WHERE id=?', [userId], (err2, u) => {
            if (err2 || !u) return res.json({ success: false, message: '用户不存在' });
            const oldLevel = u.level || 0;
            if (oldLevel === newLevel)
                return res.json({ success: true, message: '等级未变化' });

            db.run('UPDATE users SET level=? WHERE id=?', [newLevel, userId], err3 => {
                if (err3) return res.json({ success: false, message: '修改失败' });
                db.run(
                    'INSERT INTO user_level_logs (user_id, old_level, new_level, delta, reason, operator_id) VALUES (?,?,?,?,?,?)',
                    [userId, oldLevel, newLevel, newLevel - oldLevel, 'admin_adjust', operatorId]
                );
                logAdmin(req, 'update_user_level', `user_id=${userId}, ${oldLevel}->${newLevel}`);
                res.json({ success: true, message: '修改成功' });
            });
        });
    });
});

// ================== 系统管理：权限/日志/安全/信息 ==================
app.get('/admin/rolePermissions', requirePermission('system', 'view'), (req, res) => {
    db.get('SELECT value FROM system_settings WHERE key=?', ['role_permissions'], (err, row) => {
        if (err || !row) return res.json(DEFAULT_ROLE_PERMISSIONS);
        res.json(normalizePermissions(row?.value || DEFAULT_ROLE_PERMISSIONS));
    });
});

app.post('/admin/rolePermissions', requireSuperAdmin, requirePermission('system', 'edit'), (req, res) => {
    const value = JSON.stringify(req.body || {});
    db.run(
        'INSERT OR REPLACE INTO system_settings (key,value) VALUES (?,?)',
        ['role_permissions', value],
        err => {
            if (err) return res.json({ success: false, message: '保存失败' });
            logAdmin(req, 'update_permissions', '');
            res.json({ success: true, message: '保存成功' });
        }
    );
});

app.get('/admin/logs', requirePermission('system', 'view'), (req, res) => {
    const limit = Math.min(200, parseInt(req.query.limit, 10) || 50);
    const offset = Math.max(0, parseInt(req.query.offset, 10) || 0);
    db.all(
        'SELECT id,username,action,detail,ip,created_at FROM admin_logs ORDER BY id DESC LIMIT ? OFFSET ?',
        [limit, offset],
        (err, rows) => {
            if (err) return res.status(500).json({ error: '数据库错误' });
            res.json(rows || []);
        }
    );
});

app.post('/admin/logs/clear', requireSuperAdmin, requirePermission('system', 'edit'), (req, res) => {
    const password = String(req.body?.password || '').trim();
    if (!password) return res.json({ success: false, message: '请输入密码' });
    const username = getAuthUsername(req);
    if (!username) return res.status(401).json({ success: false, message: '未登录' });

    db.get('SELECT password FROM users WHERE username=?', [username], (err, row) => {
        if (err || !row) return res.status(500).json({ success: false, message: '校验失败' });
        const ok = bcrypt.compareSync(password, row.password);
        if (!ok) return res.status(403).json({ success: false, message: '密码错误' });
        db.run('DELETE FROM admin_logs', [], err2 => {
            if (err2) return res.status(500).json({ success: false, message: '删除失败' });
            res.json({ success: true, message: '已删除' });
        });
    });
});

app.get('/admin/securitySettings', requirePermission('system', 'view'), (req, res) => {
    getSecuritySettings(sec => res.json(sec));
});

app.post('/admin/securitySettings', requireSuperAdmin, requirePermission('system', 'edit'), (req, res) => {
    const min_password_len = Math.max(4, parseInt(req.body.min_password_len, 10) || 6);
    const max_login_attempts = Math.max(1, parseInt(req.body.max_login_attempts, 10) || 5);
    const lock_minutes = Math.max(1, parseInt(req.body.lock_minutes, 10) || 10);
    const ip_whitelist = String(req.body.ip_whitelist || '').trim();
    db.run(
        `UPDATE security_settings
         SET min_password_len=?, max_login_attempts=?, lock_minutes=?, ip_whitelist=?
         WHERE id=1`,
        [min_password_len, max_login_attempts, lock_minutes, ip_whitelist],
        err => {
            if (err) return res.json({ success: false, message: '保存失败' });
            logAdmin(req, 'update_security_settings', '');
            res.json({ success: true, message: '保存成功' });
        }
    );
});

app.get('/admin/systemInfo', requirePermission('system', 'view'), (req, res) => {
    const dbFile = path.join(__dirname, 'mysite.db');
    let dbSize = 0;
    try {
        const stat = fs.statSync(dbFile);
        dbSize = stat.size;
    } catch {}
    res.json({
        uptime: process.uptime(),
        node: process.version,
        platform: process.platform,
        memory: process.memoryUsage(),
        dbSize
    });
});

// ================== 通勤（管理员端） ==================
app.get('/admin/commute/overview', requirePermission('commute', 'view'), async (req, res) => {
    try {
        const monthStr = String(req.query.month || '').trim();
        const range = getMonthRange(monthStr);
        const { days } = buildMonthDays(range.month);

        const holidayRows = await dbAllAsync(
            'SELECT date, name FROM commute_holidays WHERE date BETWEEN ? AND ?',
            [range.start, range.end]
        );
        const holidaySet = new Set((holidayRows || []).map(r => r.date));
        const workdays = days.filter(d => !isWeekend(d) && !holidaySet.has(d));

        const employees = await dbAllAsync(
            `SELECT id, username, nickname
             FROM users
             WHERE role='employee'
             ORDER BY id ASC`,
            []
        );
        const employeeIds = (employees || []).map(u => u.id);
        if (employeeIds.length === 0) return res.json({ success: true, month: range.month, rows: [] });

        const logs = await dbAllAsync(
            `SELECT user_id, date, checkin_at
             FROM commute_logs
             WHERE date BETWEEN ? AND ?`,
            [range.start, range.end]
        );
        const approvedReqs = await dbAllAsync(
            `SELECT id, user_id, start_date, end_date, decided_by, decided_at
             FROM commute_exempt_requests
             WHERE status='approved' AND start_date<=? AND end_date>=?`,
            [range.end, range.start]
        );

        const reqByUser = new Map();
        (approvedReqs || []).forEach(r => {
            const list = reqByUser.get(r.user_id) || [];
            list.push(r);
            reqByUser.set(r.user_id, list);
        });

        const logByUser = new Map();
        (logs || []).forEach(l => {
            if (!employeeIds.includes(l.user_id)) return;
            const map = logByUser.get(l.user_id) || new Map();
            map.set(l.date, l.checkin_at);
            logByUser.set(l.user_id, map);
        });

        function isExemptForDate(reqList, date) {
            if (!Array.isArray(reqList) || reqList.length === 0) return false;
            return reqList.some(r => r.start_date <= date && r.end_date >= date);
        }

        const rows = (employees || []).map(u => {
            const reqList = reqByUser.get(u.id) || [];
            const logsMap = logByUser.get(u.id) || new Map();

            let exemptDays = 0;
            let checkedInExpected = 0;
            let lastCheckinAt = null;
            workdays.forEach(date => {
                const exempt = isExemptForDate(reqList, date);
                if (exempt) {
                    exemptDays += 1;
                    return;
                }
                if (logsMap.has(date)) checkedInExpected += 1;
            });
            for (const v of logsMap.values()) {
                if (!lastCheckinAt || String(v) > String(lastCheckinAt)) lastCheckinAt = v;
            }

            const expected = Math.max(0, workdays.length - exemptDays);
            const missed = Math.max(0, expected - checkedInExpected);
            return {
                user_id: u.id,
                username: u.username,
                nickname: u.nickname,
                expected,
                checked_in: checkedInExpected,
                exempt: exemptDays,
                missed,
                last_checkin_at: lastCheckinAt
            };
        });

        res.json({ success: true, month: range.month, rows });
    } catch (err) {
        res.status(500).json({ success: false, message: '数据库错误' });
    }
});

app.get('/admin/commute/abnormal', requirePermission('commute', 'view'), async (req, res) => {
    try {
        const threshold = Math.min(60, Math.max(1, parseInt(req.query.days, 10) || 5));
        const today = formatLocalDate(new Date());
        const start = addDays(today, -180);
        const startDate = start || today;

        const [employees, logs, holidays, approvedReqs] = await Promise.all([
            dbAllAsync(
                `SELECT id, username, nickname
                 FROM users
                 WHERE role='employee'
                 ORDER BY id ASC`,
                []
            ),
            dbAllAsync(
                `SELECT user_id, date, checkin_at
                 FROM commute_logs
                 WHERE date >= ?`,
                [startDate]
            ),
            dbAllAsync('SELECT date FROM commute_holidays WHERE date >= ?', [startDate]),
            dbAllAsync(
                `SELECT user_id, start_date, end_date, start_time, end_time
                 FROM commute_exempt_requests
                 WHERE status='approved' AND end_date >= ?`,
                [startDate]
            )
        ]);

        const holidaySet = new Set((holidays || []).map(r => r.date));

        const checkinByUser = new Map();
        (logs || []).forEach(r => {
            const m = checkinByUser.get(r.user_id) || new Map();
            m.set(r.date, r.checkin_at);
            checkinByUser.set(r.user_id, m);
        });

        const exemptByUser = new Map();
        (approvedReqs || []).forEach(r => {
            const list = exemptByUser.get(r.user_id) || [];
            list.push(r);
            exemptByUser.set(r.user_id, list);
        });

        function isExemptFullDay(userId, dateStr) {
            const list = exemptByUser.get(userId) || [];
            return list.some(x => x.start_date <= dateStr && x.end_date >= dateStr);
        }

        // streak counts consecutive missed WORKDAYS, ending at yesterday (avoid false positives early today)
        const fromDate = addDays(today, -1);
        const maxLookback = 365;

        function computeStreak(userId) {
            if (!fromDate) return { streak: 0, lastGoodDate: null };
            let streak = 0;
            let lastGoodDate = null;
            let cursor = fromDate;
            for (let i = 0; i < maxLookback; i += 1) {
                if (!cursor) break;
                if (isWeekend(cursor) || holidaySet.has(cursor)) {
                    cursor = addDays(cursor, -1);
                    continue;
                }
                const checked = checkinByUser.get(userId)?.has(cursor);
                const exempt = isExemptFullDay(userId, cursor);
                if (checked || exempt) {
                    lastGoodDate = cursor;
                    break;
                }
                streak += 1;
                cursor = addDays(cursor, -1);
            }
            return { streak, lastGoodDate };
        }

        function getLastCheckinAt(userId) {
            const m = checkinByUser.get(userId);
            if (!m) return null;
            let maxDate = null;
            let at = null;
            for (const [d, v] of m.entries()) {
                if (!maxDate || d > maxDate) {
                    maxDate = d;
                    at = v;
                }
            }
            return at;
        }

        const rows = (employees || []).map(u => {
            const { streak, lastGoodDate } = computeStreak(u.id);
            return {
                user_id: u.id,
                username: u.username,
                nickname: u.nickname,
                streak,
                last_good_date: lastGoodDate,
                last_checkin_at: getLastCheckinAt(u.id)
            };
        }).filter(r => r.streak >= threshold);

        res.json({ success: true, threshold, rows });
    } catch (err) {
        res.status(500).json({ success: false, message: '数据库错误' });
    }
});

app.get('/admin/commute/exemptRequests', requirePermission('commute', 'view'), async (req, res) => {
    try {
        const status = String(req.query.status || '').trim();
        const where = status && status !== 'all' ? 'WHERE r.status=?' : '';
        const params = status && status !== 'all' ? [status] : [];
        const rows = await dbAllAsync(
            `SELECT r.id, r.user_id, r.target_admin_id, r.start_date, r.end_date, r.start_time, r.end_time, r.reason,
                    r.status, r.decided_by, r.decided_at, r.created_at,
                    u.username AS user_username, u.nickname AS user_nickname,
                    t.username AS target_username, t.nickname AS target_nickname,
                    d.username AS decided_username, d.nickname AS decided_nickname
             FROM commute_exempt_requests r
             JOIN users u ON u.id = r.user_id
             LEFT JOIN users t ON t.id = r.target_admin_id
             LEFT JOIN users d ON d.id = r.decided_by
             ${where}
             ORDER BY r.id DESC
             LIMIT 200`,
            params
        );
        res.json(rows || []);
    } catch (err) {
        res.status(500).json({ error: '数据库错误' });
    }
});

app.post('/admin/commute/exemptRequests/approve', requireLogin, requirePermission('commute', 'edit'), async (req, res) => {
    try {
        const id = parseInt(req.body?.id, 10);
        if (!id) return res.json({ success: false, message: '缺少ID' });
        const row = await dbGetAsync(
            'SELECT id, user_id, target_admin_id, start_date, end_date, status FROM commute_exempt_requests WHERE id=?',
            [id]
        );
        if (!row) return res.json({ success: false, message: '记录不存在' });
        if (row.status !== 'pending') return res.json({ success: false, message: '状态不允许' });
        if (req.currentUser.role !== 'super_admin' && req.currentUser.id !== row.target_admin_id) {
            return res.status(403).json({ success: false, message: '无权审批' });
        }
        await dbRunAsync(
            `UPDATE commute_exempt_requests
             SET status='approved', decided_by=?, decided_at=datetime('now','localtime')
             WHERE id=?`,
            [req.currentUser.id, id]
        );
        logAdmin(req, 'commute_approve_exempt', `request_id=${id}, user_id=${row.user_id}, range=${row.start_date}~${row.end_date}`);
        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ success: false, message: '审批失败' });
    }
});

app.post('/admin/commute/exemptRequests/reject', requireLogin, requirePermission('commute', 'edit'), async (req, res) => {
    try {
        const id = parseInt(req.body?.id, 10);
        if (!id) return res.json({ success: false, message: '缺少ID' });
        const row = await dbGetAsync(
            'SELECT id, user_id, target_admin_id, start_date, end_date, status FROM commute_exempt_requests WHERE id=?',
            [id]
        );
        if (!row) return res.json({ success: false, message: '记录不存在' });
        if (row.status !== 'pending') return res.json({ success: false, message: '状态不允许' });
        if (req.currentUser.role !== 'super_admin' && req.currentUser.id !== row.target_admin_id) {
            return res.status(403).json({ success: false, message: '无权审批' });
        }
        await dbRunAsync(
            `UPDATE commute_exempt_requests
             SET status='rejected', decided_by=?, decided_at=datetime('now','localtime')
             WHERE id=?`,
            [req.currentUser.id, id]
        );
        logAdmin(req, 'commute_reject_exempt', `request_id=${id}, user_id=${row.user_id}, range=${row.start_date}~${row.end_date}`);
        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ success: false, message: '审批失败' });
    }
});

app.get('/admin/commute/holidays', requirePermission('commute', 'view'), async (req, res) => {
    try {
        const rows = await dbAllAsync('SELECT date, name, created_at FROM commute_holidays ORDER BY date DESC', []);
        res.json(rows || []);
    } catch (err) {
        res.status(500).json({ error: '数据库错误' });
    }
});

app.post('/admin/commute/holidays', requireLogin, requirePermission('commute', 'edit'), async (req, res) => {
    try {
        const date = String(req.body?.date || '').trim();
        const name = String(req.body?.name || '').trim();
        if (!isValidDateStr(date)) return res.json({ success: false, message: '日期不合法' });
        await dbRunAsync(
            `INSERT OR REPLACE INTO commute_holidays (date, name, created_by)
             VALUES (?,?,?)`,
            [date, name, req.currentUser.id]
        );
        logAdmin(req, 'commute_add_holiday', `date=${date}, name=${name}`);
        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ success: false, message: '保存失败' });
    }
});

app.post('/admin/commute/holidays/bulk', requireLogin, requirePermission('commute', 'edit'), async (req, res) => {
    try {
        const items = Array.isArray(req.body?.items) ? req.body.items : [];
        if (!items.length) return res.json({ success: false, message: '缺少数据' });
        if (items.length > 200) return res.json({ success: false, message: '数量过多' });

        for (const it of items) {
            const date = String(it?.date || '').trim();
            const name = String(it?.name || '').trim();
            if (!isValidDateStr(date)) return res.json({ success: false, message: '日期不合法' });
            if (name.length > 50) return res.json({ success: false, message: '名称过长' });
        }

        for (const it of items) {
            const date = String(it.date).trim();
            const name = String(it.name || '').trim();
            await dbRunAsync(
                `INSERT OR REPLACE INTO commute_holidays (date, name, created_by)
                 VALUES (?,?,?)`,
                [date, name, req.currentUser.id]
            );
        }

        logAdmin(req, 'commute_add_holiday', `bulk_count=${items.length}`);
        res.json({ success: true, count: items.length });
    } catch (err) {
        res.status(500).json({ success: false, message: '保存失败' });
    }
});

app.post('/admin/commute/holidays/delete', requireLogin, requirePermission('commute', 'edit'), async (req, res) => {
    try {
        const date = String(req.body?.date || '').trim();
        if (!isValidDateStr(date)) return res.json({ success: false, message: '日期不合法' });
        await dbRunAsync('DELETE FROM commute_holidays WHERE date=?', [date]);
        logAdmin(req, 'commute_delete_holiday', `date=${date}`);
        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ success: false, message: '删除失败' });
    }
});

// ================== 产品管理接口 ==================
app.get('/admin/getProducts', requirePermission('products', 'view'), (req, res) => {
    db.all(
        'SELECT * FROM products ORDER BY display_order DESC, id DESC',
        [],
        (err, rows) => {
            if (err) return res.status(500).json({ error: '数据库错误' });
            res.json(rows);
        }
    );
});

app.get('/admin/getComments', requirePermission('data', 'view'), (req, res) => {
    db.all(
        `SELECT c.id, c.content, c.rating, c.remind_to, c.created_at,
                u.username, u.nickname,
                p.title AS product_title
         FROM comments c
         JOIN users u ON u.id = c.user_id
         JOIN products p ON p.id = c.product_id
         ORDER BY c.id DESC`,
        [],
        (err, rows) => {
            if (err) return res.status(500).json({ error: '数据库错误' });
            res.json(rows || []);
        }
    );
});

// ================== 公告管理 ==================
app.get('/admin/getAnnouncements', requirePermission('data', 'view'), (req, res) => {
    db.all(
        'SELECT id,title,content,status,created_at FROM announcements ORDER BY id DESC',
        [],
        (err, rows) => {
            if (err) return res.status(500).json({ error: '数据库错误' });
            res.json(rows || []);
        }
    );
});

app.post('/admin/addAnnouncement', requirePermission('data', 'edit'), (req, res) => {
    const { title, content, status } = req.body;
    if (!title || !String(title).trim())
        return res.json({ success: false, message: '标题不能为空' });
    const safeStatus = status === 'inactive' ? 'inactive' : 'active';
    db.run(
        'INSERT INTO announcements (title,content,status) VALUES (?,?,?)',
        [String(title).trim(), String(content || ''), safeStatus],
        err => {
            if (err) return res.json({ success: false, message: '添加失败' });
            logAdmin(req, 'add_announcement', `title=${title}`);
            res.json({ success: true, message: '添加成功' });
        }
    );
});

app.post('/admin/editAnnouncement', requirePermission('data', 'edit'), (req, res) => {
    const { id, title, content, status } = req.body;
    if (!id) return res.json({ success: false, message: '缺少ID' });
    const fields = [];
    const params = [];
    if (title !== undefined) { fields.push('title=?'); params.push(String(title)); }
    if (content !== undefined) { fields.push('content=?'); params.push(String(content)); }
    if (status !== undefined) {
        const safeStatus = status === 'inactive' ? 'inactive' : 'active';
        fields.push('status=?'); params.push(safeStatus);
    }
    if (fields.length === 0) return res.json({ success: false, message: '没有可更新的内容' });
    const sql = `UPDATE announcements SET ${fields.join(', ')} WHERE id=?`;
    params.push(id);
    db.run(sql, params, err => {
        if (err) return res.json({ success: false, message: '修改失败' });
        logAdmin(req, 'edit_announcement', `id=${id}`);
        res.json({ success: true, message: '修改成功' });
    });
});

app.post('/admin/deleteAnnouncement', requirePermission('data', 'edit'), (req, res) => {
    const { id } = req.body;
    if (!id) return res.json({ success: false, message: '缺少ID' });
    db.run('DELETE FROM announcements WHERE id=?', [id], err => {
        if (err) return res.json({ success: false, message: '删除失败' });
        logAdmin(req, 'delete_announcement', `id=${id}`);
        res.json({ success: true, message: '删除成功' });
    });
});

// ================== 数据管理模块 ==================
app.get('/admin/stats', requirePermission('stats', 'view'), (req, res) => {
    const stats = {};
    db.get('SELECT COUNT(*) AS totalUsers FROM users', [], (err, row) => {
        if (err) return res.status(500).json({ error: '数据库错误' });
        stats.totalUsers = row.totalUsers || 0;
        db.get('SELECT COUNT(*) AS totalProducts FROM products', [], (err2, row2) => {
            if (err2) return res.status(500).json({ error: '数据库错误' });
            stats.totalProducts = row2.totalProducts || 0;
            db.get(
                "SELECT COUNT(*) AS todayUsers FROM users WHERE DATE(created_at) = DATE('now','localtime')",
                [],
                (err3, row3) => {
                    if (err3) return res.status(500).json({ error: '数据库错误' });
                    stats.todayUsers = row3.todayUsers || 0;
                    db.get(
                        "SELECT COUNT(*) AS todayProducts FROM products WHERE DATE(created_at) = DATE('now','localtime')",
                        [],
                        (err4, row4) => {
                            if (err4) return res.status(500).json({ error: '数据库错误' });
                            stats.todayProducts = row4.todayProducts || 0;
                            res.json(stats);
                        }
                    );
                }
            );
        });
    });
});

app.get('/admin/stats/trend', requirePermission('stats', 'view'), (req, res) => {
    const startExpr = "DATE('now','localtime','-6 day')";
    db.all(
        `SELECT DATE(created_at) AS day, COUNT(*) AS count
         FROM users
         WHERE DATE(created_at) >= ${startExpr}
         GROUP BY day
         ORDER BY day ASC`,
        [],
        (err, userRows) => {
            if (err) return res.status(500).json({ error: '数据库错误' });
            db.all(
                `SELECT DATE(created_at) AS day, COUNT(*) AS count
                 FROM products
                 WHERE DATE(created_at) >= ${startExpr}
                 GROUP BY day
                 ORDER BY day ASC`,
                [],
                (err2, productRows) => {
                    if (err2) return res.status(500).json({ error: '数据库错误' });

                    const days = [];
                    const users = [];
                    const products = [];
                    const userMap = new Map((userRows || []).map(r => [r.day, r.count]));
                    const productMap = new Map((productRows || []).map(r => [r.day, r.count]));

                    // 生成最近7天的日期（本地时间）
                    for (let i = 6; i >= 0; i--) {
                        const d = new Date();
                        d.setHours(0,0,0,0);
                        d.setDate(d.getDate() - i);
                        const yyyy = d.getFullYear();
                        const mm = String(d.getMonth() + 1).padStart(2, '0');
                        const dd = String(d.getDate()).padStart(2, '0');
                        const key = `${yyyy}-${mm}-${dd}`;
                        days.push(key);
                        users.push(userMap.get(key) || 0);
                        products.push(productMap.get(key) || 0);
                    }

                    res.json({ days, users, products });
                }
            );
        }
    );
});

function csvEscape(value) {
    if (value === null || value === undefined) return '';
    const str = String(value);
    if (str.includes('"') || str.includes(',') || str.includes('\n')) {
        return `"${str.replace(/"/g, '""')}"`;
    }
    return str;
}

app.get('/admin/export/users', requirePermission('data', 'view'), (req, res) => {
    db.all('SELECT id,username,nickname,email,phone,role,created_at FROM users', [], (err, rows) => {
        if (err) return res.status(500).json({ error: '数据库错误' });
        const header = ['id','username','nickname','email','phone','role','created_at'];
        const lines = [header.join(',')];
        rows.forEach(r => {
            lines.push(header.map(h => csvEscape(r[h])).join(','));
        });
        const csv = lines.join('\n');
        res.setHeader('Content-Type', 'text/csv; charset=utf-8');
        res.setHeader('Content-Disposition', 'attachment; filename="users.csv"');
        res.send('\uFEFF' + csv);
        logAdmin(req, 'export_users_csv', '');
    });
});

app.get('/admin/export/products', requirePermission('data', 'view'), (req, res) => {
    db.all('SELECT id,title,description,image,price,display_order,created_at FROM products', [], (err, rows) => {
        if (err) return res.status(500).json({ error: '数据库错误' });
        const header = ['id','title','description','image','price','display_order','created_at'];
        const lines = [header.join(',')];
        rows.forEach(r => {
            lines.push(header.map(h => csvEscape(r[h])).join(','));
        });
        const csv = lines.join('\n');
        res.setHeader('Content-Type', 'text/csv; charset=utf-8');
        res.setHeader('Content-Disposition', 'attachment; filename="products.csv"');
        res.send('\uFEFF' + csv);
        logAdmin(req, 'export_products_csv', '');
    });
});

function sendXlsx(res, rows, sheetName, fileName) {
    const wb = XLSX.utils.book_new();
    const ws = XLSX.utils.json_to_sheet(rows || []);
    XLSX.utils.book_append_sheet(wb, ws, sheetName);
    const buffer = XLSX.write(wb, { type: 'buffer', bookType: 'xlsx' });
    res.setHeader(
        'Content-Type',
        'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
    );
    res.setHeader('Content-Disposition', `attachment; filename="${fileName}"`);
    res.send(buffer);
}

app.get('/admin/export/users.xlsx', requirePermission('data', 'view'), (req, res) => {
    db.all('SELECT id,username,nickname,email,phone,role,created_at FROM users', [], (err, rows) => {
        if (err) return res.status(500).json({ error: '数据库错误' });
        sendXlsx(res, rows, 'users', 'users.xlsx');
        logAdmin(req, 'export_users_xlsx', '');
    });
});

app.get('/admin/export/products.xlsx', requirePermission('data', 'view'), (req, res) => {
    db.all('SELECT id,title,description,image,price,display_order,created_at FROM products', [], (err, rows) => {
        if (err) return res.status(500).json({ error: '数据库错误' });
        sendXlsx(res, rows, 'products', 'products.xlsx');
        logAdmin(req, 'export_products_xlsx', '');
    });
});

app.get('/admin/backup', requireSuperAdmin, requirePermission('data', 'edit'), (req, res) => {
    const dbFile = path.join(__dirname, 'mysite.db');
    const backupName = `mysite_backup_${Date.now()}.db`;
    const backupPath = path.join(dataDir, backupName);
    fs.copyFile(dbFile, backupPath, err => {
        if (err) return res.status(500).json({ success: false, message: '备份失败' });
        res.download(backupPath, backupName, () => {
            fs.unlink(backupPath, () => {});
        });
        logAdmin(req, 'backup_db', backupName);
    });
});

app.post('/admin/restore', requireSuperAdmin, requirePermission('data', 'edit'), dataUpload.single('dbfile'), (req, res) => {
    if (!req.file) return res.status(400).json({ success: false, message: '未上传文件' });
    const uploadedPath = req.file.path;
    const dbFile = path.join(__dirname, 'mysite.db');

    db.close(err => {
        if (err) return res.status(500).json({ success: false, message: '关闭数据库失败' });
        fs.copyFile(uploadedPath, dbFile, copyErr => {
            if (copyErr) return res.status(500).json({ success: false, message: '恢复失败' });
            res.json({ success: true, message: '恢复成功，服务将重启' });
            logAdmin(req, 'restore_db', req.file?.filename || '');
            // 触发 nodemon 重启
            setTimeout(() => process.exit(0), 200);
        });
    });
});

app.post('/admin/addProduct', requirePermission('products', 'edit'), upload.array('image', 5), (req, res) => {
    const username = getAuthUsername(req);
    if (!username)
        return res.status(401).json({ success: false, message: '未登录' });

    db.get('SELECT role FROM users WHERE username=?', [username], (err, row) => {
        if (err || !row)
            return res.json({ success: false, message: '服务器错误' });
        if (row.role !== 'admin' && row.role !== 'super_admin')
            return res.json({ success: false, message: '权限不足' });

        const { title, description, price, remind_to } = req.body;
        const priceValue = Number(price);
        const safePrice = Number.isFinite(priceValue) ? priceValue : 0;
        const images = req.files.map(f => '/uploads/' + f.filename);

        db.run(
            'INSERT INTO products (title,description,image,price,created_by,remind_to,display_order) VALUES (?,?,?,?,?,?,?)',
            [title, description, images[0] || '', safePrice, row.id, String(remind_to || ''), Date.now()],
            err => {
                if (err)
                    return res.json({ success: false, message: '添加失败' });
                logAdmin(req, 'add_product', `title=${title}`);
                res.json({ success: true, message: '添加成功' });
            }
        );
    });
});

app.post('/admin/editProduct', requirePermission('products', 'edit'), upload.array('image', 5), (req, res) => {
    const { id, title, description, price, remind_to } = req.body;
    const username = getAuthUsername(req);
    if (!username)
        return res.status(401).json({ success: false, message: '未登录' });

    db.get('SELECT role FROM users WHERE username=?', [username], (err, row) => {
        if (err || !row)
            return res.json({ success: false, message: '服务器错误' });
        if (row.role !== 'admin' && row.role !== 'super_admin')
            return res.json({ success: false, message: '权限不足' });

        let imagePath = null;
        if (req.files.length > 0)
            imagePath = '/uploads/' + req.files[0].filename;

        const fields = [];
        const params = [];

        if (title !== undefined) {
            fields.push('title=?');
            params.push(title);
        }
        if (description !== undefined) {
            fields.push('description=?');
            params.push(description);
        }
        if (price !== undefined) {
            const priceValue = Number(price);
            const safePrice = Number.isFinite(priceValue) ? priceValue : 0;
            fields.push('price=?');
            params.push(safePrice);
        }
        if (remind_to !== undefined) {
            fields.push('remind_to=?');
            params.push(String(remind_to));
        }
        if (imagePath) {
            fields.push('image=?');
            params.push(imagePath);
        }

        if (fields.length === 0) {
            return res.json({ success: false, message: '没有可更新的内容' });
        }

        const sql = `UPDATE products SET ${fields.join(', ')} WHERE id=?`;
        params.push(id);

        db.run(sql, params, err => {
            if (err)
                return res.json({ success: false, message: '修改失败' });
            logAdmin(req, 'edit_product', `id=${id}`);
            res.json({ success: true, message: '修改成功' });
        });
    });
});

app.post('/admin/deleteProduct', requirePermission('products', 'edit'), (req, res) => {
    const { id } = req.body;
    const username = getAuthUsername(req);
    if (!username)
        return res.status(401).json({ success: false, message: '未登录' });

    db.get('SELECT role FROM users WHERE username=?', [username], (err, row) => {
        if (err || !row)
            return res.json({ success: false, message: '服务器错误' });
        if (row.role !== 'super_admin')
            return res.json({
                success: false,
                message: '只有超级管理员可以删除产品'
            });

        db.run('DELETE FROM products WHERE id=?', [id], err => {
            if (err)
                return res.json({ success: false, message: '删除失败' });
            logAdmin(req, 'delete_product', `id=${id}`);
            res.json({ success: true, message: '删除成功' });
        });
    });
});

app.post('/admin/topProduct', requirePermission('products', 'edit'), (req, res) => {
    const { id } = req.body;
    const username = getAuthUsername(req);
    if (!username)
        return res.status(401).json({ success: false, message: '未登录' });

    db.get('SELECT role FROM users WHERE username=?', [username], (err, row) => {
        if (err || !row)
            return res.json({ success: false, message: '服务器错误' });
        if (row.role !== 'admin' && row.role !== 'super_admin')
            return res.json({ success: false, message: '权限不足' });

        db.run(
            'UPDATE products SET display_order=? WHERE id=?',
            [Date.now(), id],
            err => {
                if (err)
                    return res.json({ success: false, message: '置顶失败' });
                logAdmin(req, 'top_product', `id=${id}`);
                res.json({ success: true, message: '置顶成功' });
            }
        );
    });
});

// ================== 上传头像 ==================
app.post('/api/uploadAvatar', upload.single('avatar'), (req, res) => {
    const username = req.cookies.username;
    if (!username)
        return res.status(401).json({ success: false, message: '未登录' });
    if (!req.file)
        return res
            .status(400)
            .json({ success: false, message: '未上传文件' });

    const avatarPath = '/uploads/' + req.file.filename;
    db.run(
        'UPDATE users SET avatar=? WHERE username=?',
        [avatarPath, username],
        err => {
            if (err)
                return res
                    .status(500)
                    .json({ success: false, message: '保存失败' });
            res.json({ success: true, avatar: avatarPath });
        }
    );
});

// ================== 退出 ==================
app.get('/logout', (req, res) => {
    res.clearCookie('username');
    res.json({ success: true });
});

// ================== 启动 ==================
app.listen(PORT, () => {
    console.log(`🚀 服务器启动：http://localhost:${PORT}`);
});
