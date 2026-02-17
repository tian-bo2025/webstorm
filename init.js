const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcryptjs');
const path = require('path');

// ================== 解析命令行参数 ==================
// 用法示例：
// node init.js --username admin --password 123456 --role admin

const args = process.argv.slice(2);
const getArg = (key, defaultValue = null) => {
    const index = args.indexOf(key);
    if (index !== -1 && args[index + 1]) {
        return args[index + 1];
    }
    return defaultValue;
};

const username = getArg('--username');
const password = getArg('--password');
const role = getArg('--role', 'user');

// ================== 参数校验 ==================
if (!username || !password) {
    console.log('❌ 参数错误');
    console.log('👉 用法示例:');
    console.log('node init.js --username admin --password 123456 --role admin');
    process.exit(1);
}

if (!['admin', 'user'].includes(role)) {
    console.log('❌ role 只能是 admin 或 user');
    process.exit(1);
}

// ================== 数据库 ==================
const db = new sqlite3.Database(
    path.join(__dirname, 'mysite.db'),
    (err) => {
        if (err) {
            console.error('❌ 无法连接数据库:', err.message);
            process.exit(1);
        }
    }
);

console.log('🚀 开始初始化用户...');

db.serialize(() => {
    // 1️⃣ 创建表
    db.run(`
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT,
            phone TEXT,
            password TEXT NOT NULL,
            role TEXT DEFAULT 'user',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    `);

    // 2️⃣ 检查用户是否存在
    db.get(
        'SELECT id FROM users WHERE username = ?',
        [username],
        (err, row) => {
            if (err) {
                console.error('❌ 查询失败:', err.message);
                process.exit(1);
            }

            if (row) {
                console.log(`ℹ️ 用户 "${username}" 已存在，未做任何修改`);
                db.close();
                return;
            }

            // 3️⃣ 创建用户
            const hash = bcrypt.hashSync(password, 10);

            db.run(
                'INSERT INTO users (username, password, role) VALUES (?, ?, ?)',
                [username, hash, role],
                (err) => {
                    if (err) {
                        console.error('❌ 创建用户失败:', err.message);
                        process.exit(1);
                    }

                    console.log('🎉 用户创建成功！');
                    console.log(`👉 用户名: ${username}`);
                    console.log(`👉 角色: ${role}`);
                    console.log('🔐 密码已安全加密');

                    db.close();
                }
            );
        }
    );
});
