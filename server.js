const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const helmet = require('helmet'); // [BẢO MẬT] Thêm Security Headers
const rateLimit = require('express-rate-limit'); // [BẢO MẬT] Chống Brute Force
require('dotenv').config();

const app = express();
app.use(express.json());
app.use(cors());

// ==========================================
// LỚP GIÁP BẢO MẬT (CHỐNG HACKER)
// ==========================================
// 1. Helmet: Chống Clickjacking, XSS, Sniffing...
app.use(helmet());

// 2. Rate Limiting: Chống Spam API và Brute Force Login
const limiter = rateLimit({
    windowMs: 15 * 60 * 1000, // 15 phút
    max: 100, // Tối đa 100 request từ 1 IP trong 15 phút
    message: { message: "Phát hiện truy cập bất thường! Vui lòng thử lại sau 15 phút." },
    standardHeaders: true, 
    legacyHeaders: false,
});
// Áp dụng giới hạn này cho tất cả các API
app.use('/api/', limiter);


// [UPDATE]: Gọi các Models
const { User, Folder, Question, Exam, MonthlyStat } = require('./models');

mongoose.connect(process.env.MONGO_URI)
    .then(() => console.log("✅ Đã kết nối Database thành công!"))
    .catch(err => console.error("❌ Lỗi kết nối:", err));

// --- API 1, 2, 3, 4: Đăng ký, Đăng nhập, Duyệt ---
app.post('/api/register', async (req, res) => {
    try {
        const { fullname, email, password, role } = req.body;
        const userExists = await User.findOne({ email });
        if (userExists) return res.status(400).json({ message: "Email đã tồn tại!" });
        const salt = await bcrypt.genSalt(10);
        const hashedPassword = await bcrypt.hash(password, salt);
        const status = role === 'teacher' ? 'pending' : 'active';
        const newUser = new User({ fullname, email, password: hashedPassword, role, status });
        await newUser.save();
        res.status(201).json({ message: "Đăng ký thành công!" });
    } catch (error) { res.status(500).json({ message: "Lỗi Server!" }); }
});

app.post('/api/login', async (req, res) => {
    try {
        const { email, password } = req.body;
        const user = await User.findOne({ email });
        if (!user) return res.status(400).json({ message: "Sai email hoặc mật khẩu!" });
        const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch) return res.status(400).json({ message: "Sai email hoặc mật khẩu!" });
        if (user.role === 'teacher' && user.status === 'pending') {
            return res.status(403).json({ message: "Tài khoản đang chờ Admin duyệt!" });
        }
        const token = jwt.sign({ id: user._id, role: user.role }, process.env.JWT_SECRET, { expiresIn: '1d' });
        res.json({ message: "Đăng nhập thành công!", token, user: { fullname: user.fullname, role: user.role } });
    } catch (error) { res.status(500).json({ message: "Lỗi Server!" }); }
});

app.get('/api/admin/pending-teachers', async (req, res) => {
    try {
        const teachers = await User.find({ role: 'teacher', status: 'pending' }).select('-password');
        res.json(teachers);
    } catch (error) { res.status(500).json({ message: "Lỗi Server!" }); }
});

app.put('/api/admin/approve-teacher/:id', async (req, res) => {
    try {
        await User.findByIdAndUpdate(req.params.id, { status: 'active' });
        res.json({ message: "Đã duyệt!" });
    } catch (error) { res.status(500).json({ message: "Lỗi Server!" }); }
});

// --- MIDDLEWARE BẢO VỆ ---
const verifyToken = (req, res, next) => {
    const token = req.header('Authorization');
    if (!token) return res.status(401).json({ message: "Từ chối truy cập!" });
    try {
        const actualToken = token.startsWith('Bearer ') ? token.slice(7, token.length) : token;
        const verified = jwt.verify(actualToken, process.env.JWT_SECRET);
        req.user = verified; 
        next(); 
    } catch (err) { res.status(403).json({ message: "Thẻ JWT không hợp lệ!" }); }
};

// --- API 5, 6, 7, 8: Thư mục và Câu hỏi ---
app.post('/api/folders', verifyToken, async (req, res) => {
    try {
        if (req.user.role !== 'teacher') return res.status(403).json({ message: "Chỉ giáo viên!" });
        const { name, parentId } = req.body;
        const newFolder = new Folder({ name, parentId: parentId || null, teacherId: req.user.id });
        await newFolder.save();
        res.status(201).json({ message: "Tạo thành công!", folder: newFolder });
    } catch (error) { res.status(500).json({ message: "Lỗi Server!" }); }
});

app.get('/api/folders', verifyToken, async (req, res) => {
    try {
        const folders = await Folder.find({ teacherId: req.user.id });
        res.json(folders);
    } catch (error) { res.status(500).json({ message: "Lỗi Server!" }); }
});

app.post('/api/questions', verifyToken, async (req, res) => {
    try {
        if (req.user.role !== 'teacher') return res.status(403).json({ message: "Chỉ giáo viên!" });
        const { folderId, content, options, correctAnswer, level } = req.body;
        const folder = await Folder.findById(folderId);
        if (!folder || folder.teacherId.toString() !== req.user.id) return res.status(403).json({ message: "Lỗi bảo mật!" });
        const newQuestion = new Question({ folderId, content, options, correctAnswer, level });
        await newQuestion.save();
        res.status(201).json({ message: "Đã thêm câu hỏi!" });
    } catch (error) { res.status(500).json({ message: "Lỗi Server!" }); }
});

app.get('/api/questions/folder/:folderId', verifyToken, async (req, res) => {
    try {
        const folder = await Folder.findById(req.params.folderId);
        if (!folder || folder.teacherId.toString() !== req.user.id) return res.status(403).json({ message: "Lỗi bảo mật!" });
        const questions = await Question.find({ folderId: req.params.folderId });
        res.json(questions);
    } catch (error) { res.status(500).json({ message: "Lỗi Server!" }); }
});

// --- API 9, 10: Quản lý Đề Thi ---
app.post('/api/exams', verifyToken, async (req, res) => {
    try {
        if (req.user.role !== 'teacher') return res.status(403).json({ message: "Chỉ giáo viên!" });
        const { title, questionIds, timeLimit } = req.body;
        
        const questions = await Question.find({ _id: { $in: questionIds } });
        if(questions.length !== questionIds.length) return res.status(400).json({ message: "Câu hỏi không tồn tại!" });

        const folderIds = [...new Set(questions.map(q => q.folderId.toString()))];
        const folders = await Folder.find({ _id: { $in: folderIds }, teacherId: req.user.id });
        
        if(folders.length !== folderIds.length) return res.status(403).json({ message: "BẢO MẬT: Lỗi sở hữu câu hỏi!" });

        const newExam = new Exam({ title, teacherId: req.user.id, questionIds, timeLimit });
        await newExam.save();
        res.status(201).json({ message: "Tạo đề thi thành công!", exam: newExam });
    } catch (error) { res.status(500).json({ message: "Lỗi Server!" }); }
});

app.get('/api/exams/:examId', verifyToken, async (req, res) => {
    try {
        const exam = await Exam.findById(req.params.examId).populate('questionIds');
        if (!exam) return res.status(404).json({ message: "Không tìm thấy đề thi!" });
        
        const safeQuestions = exam.questionIds.map(q => ({
            _id: q._id,
            content: q.content,
            options: q.options
        }));

        res.json({ _id: exam._id, title: exam.title, timeLimit: exam.timeLimit, questions: safeQuestions });
    } catch (error) { res.status(500).json({ message: "Lỗi Server!" }); }
});

// --- API 11: Chấm điểm ---
app.post('/api/exams/:examId/submit', verifyToken, async (req, res) => {
    try {
        if (req.user.role !== 'student') return res.status(403).json({ message: "Chỉ học sinh mới được nộp bài!" });

        const { answers, timeTaken } = req.body; 
        const exam = await Exam.findById(req.params.examId).populate('questionIds');
        if (!exam) return res.status(404).json({ message: "Không tìm thấy đề thi!" });

        let score = 0;
        let correctCount = 0;

        answers.forEach(studentAnswer => {
            const realQuestion = exam.questionIds.find(q => q._id.toString() === studentAnswer.questionId);
            if (realQuestion && realQuestion.correctAnswer === studentAnswer.selectedOption) {
                score += 10;
                correctCount++;
            }
        });

        const currentMonth = new Date().getMonth() + 1 + "-" + new Date().getFullYear(); 
        let stat = await MonthlyStat.findOne({ userId: req.user.id, monthYear: currentMonth });
        
        if (!stat) {
            stat = new MonthlyStat({ userId: req.user.id, monthYear: currentMonth, totalScore: score, totalTime: timeTaken });
        } else {
            stat.totalScore += score;
            stat.totalTime += timeTaken;
        }
        await stat.save();

        res.json({ message: "Nộp bài thành công!", score: score, correctCount: correctCount, totalQuestions: exam.questionIds.length });
    } catch (error) { res.status(500).json({ message: "Lỗi Server!" }); }
});

// --- API 12: Bảng Xếp Hạng ---
app.get('/api/leaderboard', verifyToken, async (req, res) => {
    try {
        const currentMonth = new Date().getMonth() + 1 + "-" + new Date().getFullYear();
        const leaderboard = await MonthlyStat.find({ monthYear: currentMonth })
            .populate('userId', 'fullname')
            .sort({ totalScore: -1, totalTime: 1 }) 
            .limit(10);
        res.json(leaderboard);
    } catch (error) { res.status(500).json({ message: "Lỗi Server!" }); }
});

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`🚀 Server chạy tại port ${PORT}`));