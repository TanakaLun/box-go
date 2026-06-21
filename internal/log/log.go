package log

import (
	"fmt"
	"os"
	"time"
)

var logFile *os.File

func Init(path string) error {
	if path == "" {
		return nil
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return err
	}
	logFile = f
	return nil
}

func Close() {
	if logFile != nil {
		logFile.Close()
	}
}

func Info(format string, args ...interface{}) {
	msg := fmt.Sprintf(format, args...)
	output("INFO", msg)
}

func Warn(format string, args ...interface{}) {
	msg := fmt.Sprintf(format, args...)
	output("WARN", msg)
}

func Error(format string, args ...interface{}) {
	msg := fmt.Sprintf(format, args...)
	output("ERROR", msg)
}

func Debug(format string, args ...interface{}) {
	msg := fmt.Sprintf(format, args...)
	output("DEBUG", msg)
}

func output(level, msg string) {
	timestamp := time.Now().Format("2006-01-02 15:04:05")
	line := fmt.Sprintf("[%s] [%s] %s\n", timestamp, level, msg)
	fmt.Print(line)
	if logFile != nil {
		logFile.WriteString(line)
	}
}