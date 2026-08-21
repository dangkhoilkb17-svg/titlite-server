const express = require("express");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const Database = require("better-sqlite3");
const http = require("http");
const { Server } = require("socket.io");

const app = express();
const server = http.createServer(app);

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || "titlite-secret-change-later";

app.use(cors({
    origin: "*",
    methods: ["GET", "POST", "OPTIONS"]
}));

app.use(express.json());

/* DATABASE */

const db = new Database("database.db");

db.pragma("journal_mode = WAL");

db.exec(`
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        account TEXT NOT NULL,
        username TEXT NOT NULL UNIQUE,
        display_name TEXT NOT NULL,
        password_hash TEXT NOT NULL,
        birth_date TEXT NOT NULL,
        register_method TEXT NOT NULL,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )
`);

/* SOCKET.IO */

const io = new Server(server, {
    cors: {
        origin: "*",
        methods: ["GET", "POST"]
    }
});

io.on("connection", (socket) => {
    console.log("User connected:", socket.id);

    socket.on("chat-message", (message) => {
        if (!message || typeof message.text !== "string") {
            return;
        }

        const text = message.text.trim();

        if (!text) {
            return;
        }

        const sender =
            typeof message.sender === "string"
                ? message.sender
                : "Unknown";

        io.emit("chat-message", {
            text,
            sender
        });
    });

    socket.on("disconnect", () => {
        console.log("User disconnected:", socket.id);
    });
});

/* TEST SERVER */

app.get("/", (req, res) => {
    res.json({
        status: "online",
        service: "TITlite server"
    });
});

/* REGISTER */

app.post("/api/register", async (req, res) => {
    try {
        const {
            account,
            username,
            displayName,
            password,
            birthDate,
            method
        } = req.body;

        if (
            !account ||
            !username ||
            !displayName ||
            !password ||
            !birthDate ||
            !method
        ) {
            return res.status(400).json({
                message: "Vui lòng nhập đầy đủ thông tin."
            });
        }

        if (!/^@[a-zA-Z0-9_.-]{3,30}$/.test(username)) {
            return res.status(400).json({
                message:
                    "Username phải bắt đầu bằng @ và có 3-30 ký tự."
            });
        }

        if (password.length < 8) {
            return res.status(400).json({
                message:
                    "Mật khẩu phải có ít nhất 8 ký tự."
            });
        }

        if (!["email", "github", "google"].includes(method)) {
            return res.status(400).json({
                message:
                    "Phương thức đăng ký không hợp lệ."
            });
        }

        const existingUser = db
            .prepare(`
                SELECT id
                FROM users
                WHERE username = ?
            `)
            .get(username);

        if (existingUser) {
            return res.status(409).json({
                message:
                    "Username này đã được sử dụng."
            });
        }

        const passwordHash = await bcrypt.hash(password, 12);

        const result = db
            .prepare(`
                INSERT INTO users (
                    account,
                    username,
                    display_name,
                    password_hash,
                    birth_date,
                    register_method
                )
                VALUES (?, ?, ?, ?, ?, ?)
            `)
            .run(
                account,
                username,
                displayName,
                passwordHash,
                birthDate,
                method
            );

        return res.status(201).json({
            message: "Đăng ký thành công.",
            user: {
                id: result.lastInsertRowid,
                username,
                displayName
            }
        });

    } catch (error) {
        console.error("REGISTER ERROR:", error);

        return res.status(500).json({
            message: "Lỗi máy chủ khi đăng ký."
        });
    }
});

/* LOGIN */

app.post("/api/login", async (req, res) => {
    try {
        const {
            username,
            password
        } = req.body;

        if (!username || !password) {
            return res.status(400).json({
                message:
                    "Vui lòng nhập username và mật khẩu."
            });
        }

        const user = db
            .prepare(`
                SELECT *
                FROM users
                WHERE username = ?
            `)
            .get(username);

        if (!user) {
            return res.status(401).json({
                message:
                    "Username hoặc mật khẩu không đúng."
            });
        }

        const passwordCorrect = await bcrypt.compare(
            password,
            user.password_hash
        );

        if (!passwordCorrect) {
            return res.status(401).json({
                message:
                    "Username hoặc mật khẩu không đúng."
            });
        }

        const token = jwt.sign(
            {
                userId: user.id,
                username: user.username
            },
            JWT_SECRET,
            {
                expiresIn: "7d"
            }
        );

        return res.json({
            message: "Đăng nhập thành công.",
            token,
            user: {
                id: user.id,
                username: user.username,
                displayName: user.display_name
            }
        });

    } catch (error) {
        console.error("LOGIN ERROR:", error);

        return res.status(500).json({
            message:
                "Lỗi máy chủ khi đăng nhập."
        });
    }
});

/* PROFILE */

app.get("/api/profile", (req, res) => {
    const auth = req.headers.authorization;

    if (!auth || !auth.startsWith("Bearer ")) {
        return res.status(401).json({
            message: "Chưa đăng nhập."
        });
    }

    const token = auth.substring(7);

    try {
        const decoded = jwt.verify(
            token,
            JWT_SECRET
        );

        const user = db
            .prepare(`
                SELECT
                    id,
                    username,
                    display_name,
                    birth_date,
                    register_method,
                    created_at
                FROM users
                WHERE id = ?
            `)
            .get(decoded.userId);

        if (!user) {
            return res.status(404).json({
                message:
                    "Không tìm thấy tài khoản."
            });
        }

        return res.json({
            user: {
                id: user.id,
                username: user.username,
                displayName: user.display_name,
                birthDate: user.birth_date,
                registerMethod: user.register_method,
                createdAt: user.created_at
            }
        });

    } catch {
        return res.status(401).json({
            message:
                "Token không hợp lệ hoặc đã hết hạn."
        });
    }
});

/* START */

server.listen(PORT, "0.0.0.0", () => {
    console.log(
        `TITlite server running on port ${PORT}`
    );
});