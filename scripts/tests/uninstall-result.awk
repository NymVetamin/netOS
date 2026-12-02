# Report only fixed labels from the most recent attempt in the guest transcript.
BEGIN { result = "no-completion-marker" }
/^[^ ]+ Начало удаления netOS / { result = "no-completion-marker"; handover = polls = fallback = restored = 0 }
/^Возвращаем управление сетью ОС и проверяем шлюз/ { handover = 1 }
handover && /^[^ ]+ > ip -4 route show default$/ { polls++ }
/^Временно возвращён прежний шлюз для сохранения доступа/ { fallback = 1 }
/^Сеть восстановлена. Удаляем оставшиеся файлы netOS/ { restored = 1 }
/^[^ ]+ Завершение удаления: / {
    result = "other-error"
    if (/ Завершение удаления: <nil>$/) result = "success"
    else if (/штатный менеджер сети не вернул шлюз по умолчанию/) result = "default-route-timeout"
    else if (/подъём исходных auto-интерфейсов/) result = "ifup-auto"
    else if (/подъём исходных hotplug-интерфейсов/) result = "ifup-hotplug"
    else if (/восстановление исходного интерфейса /) result = "restore-interface"
    else if (/восстановление сети не завершено/) result = "network-handover"
    else if (/восстановление firewall не подтверждено/) result = "firewall"
    else if (/удаление пакетов netOS/) result = "package-removal"
}
END { printf "Uninstall result=%s handover=%d default-route-checks=%d temporary-gateway=%d network-restored=%d\n", result, handover, polls, fallback, restored }
