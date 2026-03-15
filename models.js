const mongoose = require('mongoose');

// 1. Người dùng
const UserSchema = new mongoose.Schema({
    fullname: String,
    email: { type: String, unique: true },
    password: { type: String, required: true },
    role: { type: String, enum: ['admin', 'teacher', 'student'], default: 'student' },
    status: { type: String, enum: ['pending', 'active'], default: 'active' }
});

// 2. Thư mục
const FolderSchema = new mongoose.Schema({
    name: String,
    parentId: { type: mongoose.Schema.Types.ObjectId, ref: 'Folder', default: null },
    teacherId: { type: mongoose.Schema.Types.ObjectId, ref: 'User' }
});

// 3. Câu hỏi
const QuestionSchema = new mongoose.Schema({
    folderId: { type: mongoose.Schema.Types.ObjectId, ref: 'Folder' },
    content: String,
    options: [String],
    correctAnswer: String,
    level: { type: String, enum: ['de', 'trung-binh', 'kho'] }
});

// 4. Thành tích tháng
const MonthlyStatSchema = new mongoose.Schema({
    userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
    monthYear: String,
    totalScore: { type: Number, default: 0 },
    totalTime: { type: Number, default: 0 }
});

// -----------------------------------------
// 5. BẢNG MỚI: ĐỀ THI (EXAM)
// -----------------------------------------
const ExamSchema = new mongoose.Schema({
    title: String,
    teacherId: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
    questionIds: [{ type: mongoose.Schema.Types.ObjectId, ref: 'Question' }], // Mảng chứa ID các câu hỏi
    timeLimit: { type: Number, default: 15 }, // Thời gian làm bài (phút)
    createdAt: { type: Date, default: Date.now }
});

module.exports = {
    User: mongoose.model('User', UserSchema),
    Folder: mongoose.model('Folder', FolderSchema),
    Question: mongoose.model('Question', QuestionSchema),
    MonthlyStat: mongoose.model('MonthlyStat', MonthlyStatSchema),
    Exam: mongoose.model('Exam', ExamSchema) // Đừng quên export bảng mới
};