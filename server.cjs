const http = require("http");
const express = require("express");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const Database = require("better-sqlite3");
const { Server } = require("socket.io");

const app = express();

const server = http.createServer(app);

const io = new Server(server, {
    cors: {
        origin: "*"
    }
});

app.use(express.json());

const PORT = process.env.PORT || 3000;

const JWT_SECRET =
    process.env.JWT_SECRET ||
    "TITLITE_CHANGE_THIS_SECRET";

const db = new Database("database.db");

db.pragma("journal_mode = WAL");


/* =========================
   DATABASE
========================= */

db.exec(`
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,

        email TEXT UNIQUE NOT NULL,

        username TEXT UNIQUE NOT NULL,

        display_name TEXT NOT NULL,

        password_hash TEXT,

        github_id TEXT UNIQUE,

        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );
`);


/* =========================
   HELPER
========================= */

function cleanUsername(username) {

    return String(username || "")
        .trim()
        .toLowerCase()
        .replace(/^@/, "");
}


function getUserByUsername(username) {

    return db.prepare(`
        SELECT *
        FROM users
        WHERE username = ?
    `).get(username);
}


function getUserById(id) {

    return db.prepare(`
        SELECT *
        FROM users
        WHERE id = ?
    `).get(id);
}


function createToken(user) {

    return jwt.sign(
        {
            id: user.id,

            username: user.username,

            displayName: user.display_name
        },

        JWT_SECRET,

        {
            expiresIn: "7d"
        }
    );
}


/* =========================
   SERVER TEST
========================= */

app.get("/", (req, res) => {

    res.json({
        name: "TITlite Server",

        status: "online"
    });
});


/* =========================
   REGISTER
========================= */

app.post("/api/register", async (req, res) => {

    try {

        const {
            email,
            username,
            displayName,
            password
        } = req.body;


        if (
            !email ||
            !username ||
            !displayName ||
            !password
        ) {

            return res.status(400).json({

                success: false,

                message:
                    "Vui lòng nhập đầy đủ thông tin."
            });
        }


        const cleanEmail =
            String(email)
                .trim()
                .toLowerCase();


        const cleanUser =
            cleanUsername(username);


        const cleanDisplay =
            String(displayName)
                .trim();


        if (!/^[a-z0-9_]{3,20}$/.test(cleanUser)) {

            return res.status(400).json({

                success: false,

                message:
                    "Username chỉ được chứa chữ thường, số và dấu _; dài 3-20 ký tự."
            });
        }


        if (cleanDisplay.length < 1) {

            return res.status(400).json({

                success: false,

                message:
                    "Tên hiển thị không được để trống."
            });
        }


        if (password.length < 8) {

            return res.status(400).json({

                success: false,

                message:
                    "Mật khẩu phải có ít nhất 8 ký tự."
            });
        }


        const emailExists =
            db.prepare(`
                SELECT id
                FROM users
                WHERE email = ?
            `).get(cleanEmail);


        if (emailExists) {

            return res.status(409).json({

                success: false,

                message:
                    "Email này đã được sử dụng."
            });
        }


        const usernameExists =
            db.prepare(`
                SELECT id
                FROM users
                WHERE username = ?
            `).get(cleanUser);


        if (usernameExists) {

            return res.status(409).json({

                success: false,

                message:
                    "Username này đã được sử dụng."
            });
        }


        const passwordHash =
            await bcrypt.hash(
                password,
                12
            );


        const result =
            db.prepare(`
                INSERT INTO users
                (
                    email,
                    username,
                    display_name,
                    password_hash
                )

                VALUES (?, ?, ?, ?)
            `).run(

                cleanEmail,

                cleanUser,

                cleanDisplay,

                passwordHash
            );


        const user =
            getUserById(
                result.lastInsertRowid
            );


        const token =
            createToken(user);


        res.json({

            success: true,

            message:
                "Đăng ký thành công.",

            token,

            user: {

                id: user.id,

                username:
                    user.username,

                displayName:
                    user.display_name
            }
        });


    } catch (error) {

        console.error(error);


        res.status(500).json({

            success: false,

            message:
                "Lỗi server."
        });
    }
});


/* =========================
   LOGIN
========================= */

app.post("/api/login", async (req, res) => {

    try {

        const {
            username,
            password
        } = req.body;


        if (!username || !password) {

            return res.status(400).json({

                success: false,

                message:
                    "Vui lòng nhập username và mật khẩu."
            });
        }


        const cleanUser =
            cleanUsername(username);


        const user =
            getUserByUsername(
                cleanUser
            );


        if (
            !user ||
            !user.password_hash
        ) {

            return res.status(401).json({

                success: false,

                message:
                    "Username hoặc mật khẩu không đúng."
            });
        }


        const valid =
            await bcrypt.compare(

                password,

                user.password_hash
            );


        if (!valid) {

            return res.status(401).json({

                success: false,

                message:
                    "Username hoặc mật khẩu không đúng."
            });
        }


        const token =
            createToken(user);


        res.json({

            success: true,

            message:
                "Đăng nhập thành công.",

            token,

            user: {

                id: user.id,

                username:
                    user.username,

                displayName:
                    user.display_name
            }
        });


    } catch (error) {

        console.error(error);


        res.status(500).json({

            success: false,

            message:
                "Lỗi server."
        });
    }
});


/* =========================
   AUTH MIDDLEWARE
========================= */

function authenticate(req, res, next) {

    const header =
        req.headers.authorization;


    if (!header) {

        return res.status(401).json({

            success: false,

            message:
                "Chưa đăng nhập."
        });
    }


    const token =
        header.startsWith("Bearer ")

            ? header.substring(7)

            : null;


    if (!token) {

        return res.status(401).json({

            success: false,

            message:
                "Token không hợp lệ."
        });
    }


    try {

        req.user =
            jwt.verify(
                token,
                JWT_SECRET
            );


        next();


    } catch {

        return res.status(401).json({

            success: false,

            message:
                "Phiên đăng nhập đã hết hạn."
        });
    }
}


/* =========================
   GET CURRENT USER
========================= */

app.get(
    "/api/me",

    authenticate,

    (req, res) => {

        const user =
            getUserById(
                req.user.id
            );


        if (!user) {

            return res.status(404).json({

                success: false,

                message:
                    "Không tìm thấy tài khoản."
            });
        }


        res.json({

            success: true,

            user: {

                id: user.id,

                username:
                    user.username,

                displayName:
                    user.display_name
            }
        });
    }
);


/* =========================
   SOCKET AUTH
========================= */

io.use((socket, next) => {

    const token =
        socket.handshake.auth?.token;


    if (!token) {

        return next(
            new Error(
                "UNAUTHORIZED"
            )
        );
    }


    try {

        socket.user =
            jwt.verify(
                token,
                JWT_SECRET
            );


        next();


    } catch {

        next(
            new Error(
                "INVALID_TOKEN"
            )
        );
    }
});


/* =========================
   SOCKET.IO CHAT
========================= */

io.on("connection", (socket) => {

    console.log(
        "Client connected:",
        socket.id,

        socket.user.username
    );


    socket.on(
        "chat-message",

        (data) => {

            const text =
                String(
                    data?.text || ""
                ).trim();


            if (!text) {

                return;
            }


            io.emit(
                "chat-message",

                {

                    text,

                    username:
                        socket.user.username,

                    displayName:
                        socket.user.displayName
                }
            );
        }
    );


    socket.on(
        "disconnect",

        () => {

            console.log(
                "Client disconnected:",
                socket.id
            );
        }
    );
});


/* =========================
   START
========================= */

server.listen(

    PORT,

    "0.0.0.0",

    () => {

        console.log(
            `TITlite server running on port ${PORT}`
        );
    }
);