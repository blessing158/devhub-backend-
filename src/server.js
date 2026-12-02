
const express = require("express");
const http = require("http");
const cors = require("cors");
const helmet = require("helmet");
const { Server } = require("socket.io");
const rateLimit = require("express-rate-limit");

const { checkDatabase } = require("./db");
const { router: authRouter } = require("./auth");

const app = express();
const server = http.createServer(app);

const io = new Server(server, {
    cors: {
        origin: "*",
        methods: ["GET", "POST"]
    }
});

app.use(helmet());
app.use(cors());
app.use(express.json({ limit: "1mb" }));
app.use("/api/auth", authRouter);

app.use("/api", rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 200,
    standardHeaders: "draft-8",
    legacyHeaders: false
}));

app.get("/", (req, res) => {
    res.json({
        name: "DevHub API",
        developer: "BM.DEVELOPERS",
        status: "online",
        version: "1.0.0"
    });
});

app.get("/health", async (req, res) => {
    let database = "disconnected";

    try {
        const connected = await checkDatabase();
        database = connected ? "connected" : "not_configured";
    } catch (error) {
        database = "error";
    }

    const healthy = database === "connected";

    res.status(healthy ? 200 : 503).json({
        status: healthy ? "healthy" : "waiting_for_database",
        service: "DevHub API",
        database: database,
        timestamp: new Date().toISOString()
    });
});

io.on("connection", (socket) => {
    console.log("Socket connected:", socket.id);

    socket.on("disconnect", () => {
        console.log("Socket disconnected:", socket.id);
    });
});

const PORT = process.env.PORT || 3000;

server.listen(PORT, "0.0.0.0", () => {
    console.log("DevHub API running on port " + PORT);
});
                        
