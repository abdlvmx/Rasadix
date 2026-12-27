package main

import (
	"context"
	"os"
	"os/exec"
)

// runSelfCheck выполняет самодиагностику агента и возвращает её отчёт целиком.
//
// Отдельным процессом, а не вызовом runCheck прямо здесь: проверка перечитывает
// состояние и переприсваивает глобальные deviceToken и deviceID, которыми в это
// же время пользуется рабочий цикл, — в одном процессе это гонка. Заодно отчёт
// получается ровно тем, что увидел бы человек, запустивший agent.exe -check
// руками: одна проверка, а не две расходящиеся.
//
// Ненулевой код и подробный отчёт сохраняются, чтобы найденные проблемы были
// видны в истории действий. Проверка ограничена временем и может быть отменена.
func runSelfCheck() (string, string, int) {
	ctx, cancel := context.WithTimeout(context.Background(), taskTimeout("check", ""))
	defer cancel()
	return runSelfCheckContext(ctx)
}

func runSelfCheckContext(ctx context.Context) (string, string, int) {
	exe, err := os.Executable()
	if err != nil {
		return "failed", "не удалось определить путь к агенту: " + err.Error(), 1
	}
	cmd := exec.Command(exe, "-check")
	out := runProcess(ctx, cmd)
	return out.Status, out.Output, out.ExitCode
}
