#include "event_processor.h"
#include "siem_agent.h"
#include <iostream>
#include <iomanip>
#include <chrono>
#include <sstream>
#include <regex>
#include <ctime>
#include <cstring>
#include <algorithm>
#include <unistd.h>
#include <pwd.h>

using namespace std;

EventProcessor::EventProcessor(const Vector<string>& filters)
    : exclude_patterns(filters) {
}

SecurityEvent EventProcessor::processEvent(SecurityEvent& base_event,
                                          const string& log_line,
                                          const string& agent_id) {
    // Используем переданное базовое событие, а не создаем новое
    SecurityEvent event = base_event;

    if (shouldExclude(log_line)) {
        return event;
    }
    cout << "\n[PROCESS_EVENT] ==================================" << endl;
    cout << "[PROCESS_EVENT] Source: " << event.source << endl;
    cout << "[PROCESS_EVENT] Line: " << log_line.substr(0, 150) << endl;

    cout << "[PROCESS_EVENT] Processing: source=" << event.source
         << ", user=" << event.user << ", line='" << log_line.substr(0, 100) << "'" << endl;

    // Обновляем поля, которые должны быть сгенерированы при обработке
    event.agent_id = agent_id;

    if (event.hostname.empty()) {
        char hostname[256];
        gethostname(hostname, sizeof(hostname));
        event.hostname = hostname;
    }

    // ВСЕГДА генерируем timestamp ПРИ ОБРАБОТКЕ
    auto now = chrono::system_clock::now();
    auto time_t_now = chrono::system_clock::to_time_t(now);
    stringstream ss;
    ss << put_time(gmtime(&time_t_now), "%Y-%m-%dT%H:%M:%SZ");
    event.timestamp = ss.str();
    cout << "[PROCESS_EVENT] Generated timestamp: " << event.timestamp << endl;

    // ВАЖНОЕ ИСПРАВЛЕНИЕ: Проверяем, не является ли текущий user timestamp'ом
    if (!event.user.empty() && (event.user.find('-') != string::npos || 
                                event.user.find(':') != string::npos ||
                                event.user.find('T') != string::npos)) {
        // Проверяем паттерны timestamp
        regex timestamp_pattern(R"(\d{4}-\d{2}-\d{2}[T ]?\d{2}:\d{2}:\d{2})");
        if (regex_search(event.user, timestamp_pattern)) {
            cout << "[PROCESS_EVENT] WARNING: Current user looks like timestamp: " << event.user << endl;
            event.user = "unknown";  // Сбрасываем некорректное значение
        }
    }

    // Обрабатываем специальные источники
    if (event.source == "auditd") {
        processAuditdDetails(log_line, event);
    } else if (event.source == "syslog" || event.source == "auth") {
        processSyslogDetails(log_line, event);
    } else if (event.source == "bash_history" || event.source == "bash_history_user") {
        // Используем имя пользователя, установленное в LogCollector, без перезаписи
        string username = event.user;
        processBashHistoryDetails(log_line, event, username);
    }

    // Если не определились поля - устанавливаем по умолчанию
    if (event.event_type.empty()) {
        event.event_type = determineEventType(event.source, log_line);
    }

    if (event.severity.empty()) {
        event.severity = determineSeverity(event.event_type, log_line);
    }

    // ИСПРАВЛЕНИЕ: Проверяем и корректируем user после всех обработок
    if (event.user.empty() || event.user == "unknown") {
        event.user = extractUser(log_line);
    } else {
        // Проверяем существующего user на корректность
        string checked_user = validateAndFixUsername(event.user, log_line);
        if (checked_user != event.user) {
            cout << "[PROCESS_EVENT] Corrected username from '" << event.user 
                 << "' to '" << checked_user << "'" << endl;
            event.user = checked_user;
        }
    }

    if (event.process.empty() || event.process == "unknown") {
        event.process = extractProcess(log_line);
    }

    if (event.command.empty()) {
        event.command = extractCommand(log_line);
    }

    cout << "[PROCESS_EVENT] Final: type=" << event.event_type
         << ", severity=" << event.severity
         << ", user=" << event.user
         << ", process=" << event.process << endl;
    cout << "[PROCESS_EVENT] ==================================\n" << endl;

    return event;
}

string generateEventId(const SecurityEvent& event) {
    string unique_str = event.timestamp + event.source + event.raw_log;

    size_t hash = 0;
    for (char c : unique_str) {
        hash = hash * 31 + c;
    }

    return "evt_" + to_string(hash);
}

SecurityEvent EventProcessor::processLogLine(const string& source,
                                           const string& log_line,
                                           const string& agent_id) {
    SecurityEvent event;

    if (shouldExclude(log_line)) {
        return event;
    }
    cout << "\n[PROCESS_LOG] ==================================" << endl;
    cout << "[PROCESS_LOG] Source: " << source << endl;
    cout << "[PROCESS_LOG] Line: " << log_line.substr(0, 150) << endl;

    cout << "[PROCESS_LOG] Processing: source=" << source
         << ", line='" << log_line.substr(0, 100) << "'" << endl;

    // Сначала устанавливаем общие поля
    event.source = source;
    event.agent_id = agent_id;
    event.raw_log = log_line;

    char hostname[256];
    gethostname(hostname, sizeof(hostname));
    event.hostname = hostname;

    // ВСЕГДА генерируем timestamp ПРИ ОБРАБОТКЕ
    auto now = chrono::system_clock::now();
    auto time_t_now = chrono::system_clock::to_time_t(now);
    stringstream ss;
    ss << put_time(gmtime(&time_t_now), "%Y-%m-%dT%H:%M:%SZ");
    event.timestamp = ss.str();
    cout << "[PROCESS_LOG] Generated timestamp: " << event.timestamp << endl;

    // Обрабатываем специальные источники
    if (source == "auditd") {
        processAuditdDetails(log_line, event);
    } else if (source == "syslog" || source == "auth") {
        processSyslogDetails(log_line, event);
    } else if (source == "bash_history" || source == "bash_history_user") {
        // Используем имя пользователя, установленное в LogCollector, без перезаписи
        string username = event.user;
        processBashHistoryDetails(log_line, event, username);
    }

    // Если не определились поля - устанавливаем по умолчанию
    if (event.event_type.empty()) {
        event.event_type = determineEventType(source, log_line);
    }

    if (event.severity.empty()) {
        event.severity = determineSeverity(event.event_type, log_line);
    }

    // ИСПРАВЛЕНИЕ: Проверяем и корректируем user
    if (event.user.empty() || event.user == "unknown") {
        event.user = extractUser(log_line);
    } else {
        // Проверяем существующего user на корректность
        string checked_user = validateAndFixUsername(event.user, log_line);
        if (checked_user != event.user) {
            cout << "[PROCESS_LOG] Corrected username from '" << event.user 
                 << "' to '" << checked_user << "'" << endl;
            event.user = checked_user;
        }
    }

    if (event.process.empty() || event.process == "unknown") {
        event.process = extractProcess(log_line);
    }

    if (event.command.empty()) {
        event.command = extractCommand(log_line);
    }

    cout << "[PROCESS_LOG] Final: type=" << event.event_type
         << ", severity=" << event.severity
         << ", timestamp=" << event.timestamp << endl;
    cout << "[PROCESS_LOG] ==================================\n" << endl;
    cout << "[PROCESS_LOG] Result: timestamp=" << event.timestamp
         << ", type=" << event.event_type
         << ", severity=" << event.severity << endl;

    return event;
}

void EventProcessor::processAuditdDetails(const string& log_line, SecurityEvent& event) {
    cout << "[AUDITD] Processing details. Event timestamp is: " << event.timestamp << endl;

    // НЕ парсим timestamp из audit лога!
    // Только извлекаем другие поля

    // 1. Определяем тип события
    if (event.event_type.empty()) {
        string extracted_type = extractAuditdField(log_line, "type");
        if (!extracted_type.empty() && extracted_type != "type=") {
            event.event_type = extracted_type;
        } else {
            event.event_type = determineEventType("auditd", log_line);
        }
    }

    // 2. Извлекаем пользователя (ПРИОРИТЕТ: auid -> uid -> из msg=)
    if (event.user.empty() || event.user == "unknown") {
        string audit_user;
        
        // Сначала пробуем auid
        audit_user = extractAuditdField(log_line, "auid");
        cout << "[AUDITD] auid extracted: '" << audit_user << "'" << endl;
        
        if (audit_user.empty() || audit_user == "unset" || audit_user == "-1" || 
            audit_user.find("type=") == 0 || audit_user.find("msg=") == 0) {
            // Пробуем uid
            audit_user = extractAuditdField(log_line, "uid");
            cout << "[AUDITD] uid extracted: '" << audit_user << "'" << endl;
        }
        
        // Если все еще не нашли, пробуем извлечь из msg=
        if (audit_user.empty() || audit_user == "unset" || audit_user == "-1" ||
            audit_user.find("type=") == 0 || audit_user.find("msg=") == 0) {
            size_t msg_pos = log_line.find("msg=");
            if (msg_pos != string::npos) {
                string msg_part = log_line.substr(msg_pos);
                
                // Ищем uid= в сообщении
                size_t uid_pos = msg_part.find("uid=");
                if (uid_pos != string::npos) {
                    size_t start = uid_pos + 4;
                    size_t end = msg_part.find_first_of(" \n)", start);
                    if (end != string::npos) {
                        audit_user = msg_part.substr(start, end - start);
                        cout << "[AUDITD] uid from msg=: '" << audit_user << "'" << endl;
                    }
                }
                
                // Ищем auid= в сообщении
                if (audit_user.empty() || audit_user == "unset" || audit_user == "-1") {
                    size_t auid_pos = msg_part.find("auid=");
                    if (auid_pos != string::npos) {
                        size_t start = auid_pos + 5;
                        size_t end = msg_part.find_first_of(" \n)", start);
                        if (end != string::npos) {
                            audit_user = msg_part.substr(start, end - start);
                            cout << "[AUDITD] auid from msg=: '" << audit_user << "'" << endl;
                        }
                    }
                }
            }
        }
        
        // Валидируем и устанавливаем пользователя
        if (!audit_user.empty() && audit_user != "unset" && audit_user != "-1" &&
            audit_user.find("type=") != 0 && audit_user.find("msg=") != 0) {
            
            // Проверяем, не является ли это timestamp или числом
            if (!isTimestampOrInvalidUsername(audit_user)) {
                event.user = audit_user;
                cout << "[AUDITD] User set to: " << event.user << endl;
            } else {
                cout << "[AUDITD] Skipping invalid username: " << audit_user << endl;
                event.user = "unknown";
            }
        } else {
            cout << "[AUDITD] No valid user found in audit log" << endl;
            event.user = "unknown";
        }
    }

    // 3. Извлекаем процесс (ПРИОРИТЕТ: comm -> exe -> proctitle -> по типу события)
    if (event.process.empty() || event.process == "unknown" || 
        event.process.find("type=") == 0 || event.process.find("msg=") == 0) {
        
        string process_name = "unknown";
        
        // Сначала пробуем comm= (наиболее надежное)
        string comm = extractAuditdField(log_line, "comm");
        cout << "[AUDITD] comm extracted: '" << comm << "'" << endl;
        
        if (!comm.empty() && comm != "?" && comm != "\"?\"" && 
            comm.find("type=") != 0 && comm.find("msg=") != 0 &&
            comm.length() < 50) {  // Проверяем разумную длину
            process_name = comm;
            cout << "[AUDITD] Process from comm: " << process_name << endl;
        }
        
        // Если comm не найден или некорректен, пробуем exe=
        if (process_name == "unknown" || process_name.find("type=") == 0) {
            string exe = extractAuditdField(log_line, "exe");
            cout << "[AUDITD] exe extracted: '" << exe << "'" << endl;
            
            if (!exe.empty() && exe != "?" && exe != "\"?\"" &&
                exe.find("type=") != 0 && exe.find("msg=") != 0) {
                
                // Извлекаем имя файла из пути
                size_t last_slash = exe.find_last_of('/');
                if (last_slash != string::npos && last_slash + 1 < exe.length()) {
                    process_name = exe.substr(last_slash + 1);
                } else {
                    process_name = exe;
                }
                
                // Очищаем от кавычек если есть
                if (process_name.length() >= 2 && 
                    process_name[0] == '"' && process_name[process_name.length()-1] == '"') {
                    process_name = process_name.substr(1, process_name.length() - 2);
                }
                
                cout << "[AUDITD] Process from exe: " << process_name << endl;
            }
        }
        
        // Для PROCTITLE событий пробуем proctitle=
        if ((process_name == "unknown" || process_name.find("type=") == 0) && 
            event.event_type == "PROCTITLE") {
            
            string proctitle = extractAuditdField(log_line, "proctitle");
            cout << "[AUDITD] proctitle extracted: '" << proctitle << "'" << endl;
            
            if (!proctitle.empty() && proctitle != "?" && proctitle != "\"?\"" &&
                proctitle.find("type=") != 0 && proctitle.find("msg=") != 0) {
                
                // Берем первое слово из proctitle (обычно имя программы)
                size_t space_pos = proctitle.find(' ');
                if (space_pos != string::npos) {
                    process_name = proctitle.substr(0, space_pos);
                } else {
                    process_name = proctitle;
                }
                
                cout << "[AUDITD] Process from proctitle: " << process_name << endl;
            }
        }
        
        // Если все еще не нашли, устанавливаем по типу события
        if (process_name == "unknown" || process_name.find("type=") == 0) {
            if (event.event_type == "AVC") {
                process_name = "apparmor";
            } else if (event.event_type == "SYSCALL") {
                process_name = "syscall";
            } else if (event.event_type == "PROCTITLE") {
                process_name = "unknown_proc";
            } else if (event.event_type == "USER_LOGIN") {
                process_name = "login";
            } else if (event.event_type == "USER_CMD") {
                process_name = "user_cmd";
            } else {
                process_name = "auditd";
            }
            cout << "[AUDITD] Process from event type: " << process_name << endl;
        }
        
        // Финальная проверка и установка
        if (process_name != "unknown" && process_name.find("type=") != 0 && 
            process_name.find("msg=") != 0) {
            event.process = process_name;
        } else {
            event.process = "unknown";
        }
    }

    // 4. Извлекаем команду
    if (event.command.empty()) {
        event.command = extractAuditdField(log_line, "cmd");
        if (!event.command.empty()) {
            cout << "[AUDITD] Command: " << event.command << endl;
        }
    }

    // 5. Определяем критичность если еще не установлена
    if (event.severity.empty()) {
        event.severity = determineSeverity(event.event_type, log_line);
    }

    cout << "[AUDITD] Final result: type=" << event.event_type
         << ", user=" << event.user
         << ", process=" << event.process
         << ", severity=" << event.severity << endl;
}

void EventProcessor::processSyslogDetails(const string& log_line, SecurityEvent& event) {
    cout << "[SYSLOG] Processing details. Event timestamp is: " << event.timestamp << endl;

    // ИСПРАВЛЕНИЕ: Сначала пытаемся извлечь пользователя из строки
    if (event.user.empty() || event.user == "unknown") {
        // Улучшенное извлечение для syslog/auth
        string syslog_user = extractSyslogUser(log_line);
        if (!syslog_user.empty() && syslog_user != "unknown") {
            event.user = syslog_user;
            cout << "[SYSLOG] User from syslog extraction: " << event.user << endl;
        }
    }

    // ИСПРАВЛЕНИЕ: Проверяем, не является ли строка только timestamp
    if (log_line.find('[') == string::npos && log_line.find(']') == string::npos) {
        // Это не стандартный syslog формат, возможно только timestamp
        cout << "[SYSLOG] Line doesn't contain process[pid] format, skipping detailed parsing" << endl;
        
        // Не пытаемся извлечь процесс из timestamp!
        if (event.process == "unknown") {
            event.process = "system";  // или оставить "unknown"
        }
        return;
    }

    // Оригинальный код для нормальных syslog строк
    regex syslog_regex("^[^ ]+\\s+(\\S+)\\s+(\\S+?)\\[(\\d+)\\]:\\s+(.*)$");
    smatch match;

    if (regex_search(log_line, match, syslog_regex) && match.size() > 4) {
        string log_hostname = match[1].str();
        string process_name = match[2].str();
        string pid = match[3].str();
        string message = match[4].str();

        cout << "[SYSLOG] Parsed: host=" << log_hostname
             << ", process=" << process_name
             << ", pid=" << pid << endl;

        // Устанавливаем только если еще не установлено
        if (event.process.empty() || event.process == "unknown") {
            event.process = process_name;
        }

        if (event.event_type.empty()) {
            event.event_type = determineEventType("syslog", message);
        }

        if (event.severity.empty()) {
            event.severity = determineSeverity(event.event_type, message);
        }

        // Извлекаем пользователя из сообщения с проверкой
        if (event.user.empty() || event.user == "unknown") {
            string extracted_user = extractUser(message);
            if (!extracted_user.empty() && extracted_user != "unknown" && 
                !isTimestampOrInvalidUsername(extracted_user)) {
                event.user = extracted_user;
            }
        }

        if (event.command.empty()) {
            event.command = extractCommand(message);
        }
    } else {
        // Fallback - парсим всю строку
        event.event_type = determineEventType("syslog", log_line);
        event.severity = determineSeverity(event.event_type, log_line);
        
        // Проверяем user при fallback
        if ((event.user.empty() || event.user == "unknown") && 
            !isTimestampOrInvalidUsername(log_line)) {
            event.user = extractUser(log_line);
        }
        
        cout << "[SYSLOG] Could not parse format, using fallback" << endl;
    }
}

string EventProcessor::extractSyslogUser(const string& log_line) {
    cout << "[EXTRACT_SYSLOG_USER] Line: " << log_line.substr(0, 100) << endl;
    
    // ИСПРАВЛЕНИЕ: Пропускаем строки, которые содержат только timestamp
    regex timestamp_only_regex("^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}\\.\\d+[+-]\\d{2}:\\d{2}$");
    if (regex_match(log_line, timestamp_only_regex)) {
        cout << "[EXTRACT_SYSLOG_USER] Skipping timestamp-only line" << endl;
        return "unknown";
    }
    
    // 1. SSH Accepted/Failed форматы
    if (log_line.find("Accepted") != string::npos || log_line.find("Failed") != string::npos) {
        // Формат: "Accepted password for root from 192.168.1.1"
        regex ssh_user_regex("(?:Accepted|Failed).*?(?:for|user)\\s+(\\S+)");
        smatch match;
        
        if (regex_search(log_line, match, ssh_user_regex) && match.size() > 1) {
            string user = match[1].str();
            
            // Убираем "invalid" если есть
            if (user == "invalid") {
                size_t invalid_pos = log_line.find("invalid user");
                if (invalid_pos != string::npos) {
                    size_t start = invalid_pos + 12;
                    while (start < log_line.length() && log_line[start] == ' ') start++;
                    size_t end = log_line.find(' ', start);
                    if (end == string::npos) end = log_line.length();
                    user = log_line.substr(start, end - start);
                    cout << "[EXTRACT_SYSLOG_USER] Found invalid user: " << user << endl;
                }
            }
            
            // ИСПРАВЛЕНИЕ: Проверяем, что это не число (PID)
            if (!user.empty() && user != "invalid" && 
                !isTimestampOrInvalidUsername(user)) {
                // Проверяем, что это не только цифры (PID)
                bool is_all_digits = true;
                for (char c : user) {
                    if (!isdigit(c)) {
                        is_all_digits = false;
                        break;
                    }
                }
                
                if (is_all_digits) {
                    // Это число, возможно PID, а не пользователь
                    try {
                        long pid = stol(user);
                        if (pid > 100 && pid < 100000) {
                            cout << "[EXTRACT_SYSLOG_USER] Skipping PID: " << pid << endl;
                            return "unknown";
                        }
                    } catch (...) {
                        // Не число, продолжаем
                    }
                }
                
                cout << "[EXTRACT_SYSLOG_USER] Found via SSH: " << user << endl;
                return user;
            }
        }
    }
    
    // 2. SUDO форматы
    if (log_line.find("sudo:") != string::npos) {
        // Формат: "session opened for user root"
        regex sudo_user_regex("(?:session\\s+(?:opened|closed)\\s+for\\s+user|USER=)\\s*(\\S+)");
        smatch match;
        
        if (regex_search(log_line, match, sudo_user_regex) && match.size() > 1) {
            string user = match[1].str();
            
            // Убираем точку с запятой если есть
            if (user.back() == ';') {
                user.pop_back();
            }
            
            if (!user.empty() && !isTimestampOrInvalidUsername(user)) {
                cout << "[EXTRACT_SYSLOG_USER] Found via sudo: " << user << endl;
                return user;
            }
        }
        
        // Альтернативный поиск
        size_t user_pos = log_line.find("user=");
        if (user_pos != string::npos) {
            size_t start = user_pos + 5;
            size_t end = log_line.find_first_of(" ;\n", start);
            if (end == string::npos) end = log_line.length();
            
            string user = log_line.substr(start, end - start);
            if (!user.empty() && !isTimestampOrInvalidUsername(user)) {
                cout << "[EXTRACT_SYSLOG_USER] Found via user=: " << user << endl;
                return user;
            }
        }
    }
    
    // 3. PAM форматы
    if (log_line.find("pam_unix") != string::npos) {
        // Ищем пользователя после двоеточия
        size_t colon_pos = log_line.find(":");
        if (colon_pos != string::npos && colon_pos + 2 < log_line.length()) {
            string after_colon = log_line.substr(colon_pos + 1);
            
            // Ищем слово "user"
            size_t user_word = after_colon.find("user");
            if (user_word != string::npos) {
                size_t start = user_word + 4;
                while (start < after_colon.length() && after_colon[start] == ' ') start++;
                
                size_t end = after_colon.find_first_of(" \n)", start);
                if (end == string::npos) end = after_colon.length();
                
                string user = after_colon.substr(start, end - start);
                if (!user.empty() && !isTimestampOrInvalidUsername(user)) {
                    cout << "[EXTRACT_SYSLOG_USER] Found via PAM: " << user << endl;
                    return user;
                }
            }
        }
    }
    
    // 4. Поиск по общим паттернам
    vector<regex> patterns = {
        regex("user\\s*=\\s*([^\\s;]+)"),
        regex("USER\\s*=\\s*([^\\s;]+)"),
        regex("\\b(\\w+)\\s+from\\s+[0-9]"),  // "user from IP"
        regex("\\[(\\w+)\\]"),  // [username] в конце строки
    };
    
    for (const auto& pattern : patterns) {
        smatch match;
        if (regex_search(log_line, match, pattern) && match.size() > 1) {
            string user = match[1].str();
            if (!user.empty() && user != "msg" && user != "type" && 
                !isTimestampOrInvalidUsername(user)) {
                // Проверяем, что это не PID (не только цифры)
                bool is_all_digits = true;
                for (char c : user) {
                    if (!isdigit(c)) {
                        is_all_digits = false;
                        break;
                    }
                }
                
                if (!is_all_digits || user.length() < 3) { // Короткие числа могут быть UID
                    cout << "[EXTRACT_SYSLOG_USER] Found via pattern: " << user << endl;
                    return user;
                } else {
                    // Это число, проверяем диапазон
                    try {
                        long num = stol(user);
                        if (num > 100000) { // Слишком большое для UID, вероятно PID
                            cout << "[EXTRACT_SYSLOG_USER] Skipping large number (PID?): " << user << endl;
                        } else if (num < 1000) {
                            // Системный UID
                            cout << "[EXTRACT_SYSLOG_USER] Found system UID: " << user << endl;
                            return "uid_" + user;
                        } else {
                            // Нормальный UID
                            struct passwd* pw = getpwuid(num);
                            if (pw != nullptr && pw->pw_name != nullptr) {
                                string username = pw->pw_name;
                                if (!username.empty()) {
                                    cout << "[EXTRACT_SYSLOG_USER] Mapped UID " << user << " to username: " << username << endl;
                                    return username;
                                }
                            }
                            cout << "[EXTRACT_SYSLOG_USER] Found user UID: " << user << endl;
                            return "uid_" + user;
                        }
                    } catch (...) {
                        // Не число, продолжаем
                    }
                }
            }
        }
    }
    
    cout << "[EXTRACT_SYSLOG_USER] No user found" << endl;
    return "unknown";
}

// Вспомогательная функция для bash history
void EventProcessor::processBashHistoryDetails(const string& log_line,
                                               SecurityEvent& event,
                                               const string& username) {
    cout << "[BASH_HISTORY] Processing: " << log_line << endl;

    if (log_line.empty()) {
        return;
    }

    // Устанавливаем только если еще не установлено
    if (event.user.empty() || event.user == "unknown") {
        // ИСПРАВЛЕНИЕ: Проверяем предоставленное имя пользователя
        if (!username.empty() && username != "unknown" && 
            !isTimestampOrInvalidUsername(username)) {
            event.user = username;
        } else {
            event.user = "bash_user";
        }
    }

    if (event.event_type.empty()) {
        event.event_type = "shell_command";
    }

    if (event.severity.empty()) {
        event.severity = determineSeverity("shell_command", log_line);
    }

    if (event.process.empty() || event.process == "unknown") {
        event.process = "bash";
    }

    if (event.command.empty()) {
        event.command = log_line;
    }
}

// Замените функцию shouldExclude на эту версию:

bool EventProcessor::shouldExclude(const string& log_line) {
    cout << "[SHOULD_EXCLUDE] Checking line: " << log_line.substr(0, 80) << endl;
    
    // Проверяем исключающие паттерны
    for (size_t i = 0; i < exclude_patterns.size(); i++) {
        if (log_line.find(exclude_patterns[i]) != string::npos) {
            cout << "[SHOULD_EXCLUDE] Matched exclude pattern: " << exclude_patterns[i] << endl;
            return true;
        }
    }
    
    // ИСПРАВЛЕНИЕ: Фильтруем строки, содержащие только timestamp
    // Паттерн: 2025-12-31T03:23:48.544933+07:00
    regex timestamp_only_regex1("^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}\\.\\d+[+-]\\d{2}:\\d{2}$");
    regex timestamp_only_regex2("^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}\\.\\d+$");
    
    if (regex_match(log_line, timestamp_only_regex1) || regex_match(log_line, timestamp_only_regex2)) {
        cout << "[SHOULD_EXCLUDE] Skipping timestamp-only line: " << log_line << endl;
        return true;
    }
    
    // ИСПРАВЛЕНИЕ: Фильтруем короткие строки без содержания
    if (log_line.length() < 20) {
        cout << "[SHOULD_EXCLUDE] Skipping too short line (" << log_line.length() << " chars): " << log_line << endl;
        return true;
    }
    
    // ИСПРАВЛЕНИЕ: Фильтруем строки, которые не содержат букв или цифр
    bool has_content = false;
    for (char c : log_line) {
        if (isalpha(c) || isdigit(c)) {
            has_content = true;
            break;
        }
    }
    if (!has_content) {
        cout << "[SHOULD_EXCLUDE] Skipping line without alphanumeric content: " << log_line << endl;
        return true;
    }
    
    cout << "[SHOULD_EXCLUDE] Line is OK, not excluding" << endl;
    return false;
}

string EventProcessor::determineEventType(const string& source, const string& log_line) {
    cout << "[DEBUG][determineEventType] Source: " << source << ", line: " << log_line.substr(0, 100) << endl;

    // ИСПРАВЛЕНИЕ: Пропускаем строки, которые содержат только timestamp
    regex timestamp_only_regex("^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}\\.\\d+[+-]\\d{2}:\\d{2}$");
    regex timestamp_only_regex2("^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}\\.\\d+$");
    
    if (regex_match(log_line, timestamp_only_regex) || regex_match(log_line, timestamp_only_regex2)) {
        cout << "[DEBUG] Skipping timestamp-only line" << endl;
        return "timestamp_only"; // Или "system_event", но лучше специальный тип
    }

    string line_lower = log_line;
    transform(line_lower.begin(), line_lower.end(), line_lower.begin(), ::tolower);

    // ОБЩИЕ ПАТТЕРНЫ ДЛЯ ВСЕХ ИСТОЧНИКОВ
    if (source == "syslog" || source == "auth" || source == "auditd") {
        // АВТЕНТИФИКАЦИЯ И ЛОГИНЫ
        if (line_lower.find("failed password") != string::npos ||
            line_lower.find("authentication failure") != string::npos ||
            line_lower.find("failed publickey") != string::npos) {
            cout << "[DEBUG] Found: failed_login" << endl;
            return "failed_login";
        }

        if (line_lower.find("accepted password") != string::npos ||
            line_lower.find("accepted publickey") != string::npos ||
            line_lower.find("authentication success") != string::npos) {
            cout << "[DEBUG] Found: successful_login" << endl;
            return "successful_login";
        }

        if (line_lower.find("invalid user") != string::npos) {
            cout << "[DEBUG] Found: invalid_user" << endl;
            return "invalid_user";
        }

        // СЕССИИ
        if (line_lower.find("session opened") != string::npos ||
            line_lower.find("session started") != string::npos) {
            cout << "[DEBUG] Found: session_opened" << endl;
            return "session_opened";
        }

        if (line_lower.find("session closed") != string::npos) {
            cout << "[DEBUG] Found: session_closed" << endl;
            return "session_closed";
        }

        // SSH события
        if (line_lower.find("sshd") != string::npos) {
            // Более точное определение SSH событий
            if (line_lower.find("accepted") != string::npos) {
                cout << "[DEBUG] Found: ssh_login_success" << endl;
                return "ssh_login_success";
            } else if (line_lower.find("failed") != string::npos) {
                cout << "[DEBUG] Found: ssh_login_failed" << endl;
                return "ssh_login_failed";
            } else {
                cout << "[DEBUG] Found: ssh_event" << endl;
                return "ssh_event";
            }
        }

        // SUDO
        if (line_lower.find("sudo:") != string::npos) {
            cout << "[DEBUG] Found: sudo_command" << endl;
            return "sudo_command";
        }

        // PAM аутентификация
        if (line_lower.find("pam_") != string::npos) {
            if (line_lower.find("failure") != string::npos) {
                cout << "[DEBUG] Found: pam_auth_failure" << endl;
                return "pam_auth_failure";
            } else if (line_lower.find("success") != string::npos) {
                cout << "[DEBUG] Found: pam_auth_success" << endl;
                return "pam_auth_success";
            }
        }
    }

    // AUDITD специфичные
    if (source == "auditd") {
        size_t type_pos = log_line.find("type=");
        if (type_pos != string::npos) {
            size_t space_pos = log_line.find(" ", type_pos);
            if (space_pos != string::npos) {
                string audit_type = log_line.substr(type_pos + 5, space_pos - (type_pos + 5));
                cout << "[DEBUG] Auditd event type: " << audit_type << endl;
                return audit_type;
            }
        }

        // Проверяем на USER_LOGIN
        if (log_line.find("USER_LOGIN") != string::npos) {
            return "USER_LOGIN";
        }

        // Проверяем другие аудит события
        const char* audit_types[] = {"USER_CMD", "SYSCALL", "EXECVE", "PROCTITLE", "PATH", "AVC"};
        for (const char* type : audit_types) {
            if (log_line.find(type) != string::npos) {
                return type;
            }
        }

        return "audit_event";
    }

    // BASH HISTORY
    else if (source.find("bash_history") != string::npos) {
        return "shell_command";
    }

    cout << "[DEBUG] No specific pattern found, defaulting to system_event" << endl;
    return "system_event";
}

string EventProcessor::determineSeverity(const string& event_type, const string& log_line) {
    cout << "[DEBUG][determineSeverity] Event type: " << event_type << ", line: " << log_line.substr(0, 100) << endl;

    if (event_type == "failed_login" ||
        event_type == "ssh_login_failed" ||
        event_type == "pam_auth_failure" ||
        event_type == "auth_failure" ||
        event_type == "invalid_user" ||
        event_type == "brute_force") {
        cout << "[DEBUG] Severity: high (security issue)" << endl;
        return "high";
    }

    // Средняя критичность - УСПЕШНЫЕ ЛОГИНЫ
    if (event_type == "successful_login" ||
        event_type == "ssh_login_success" ||
        event_type == "pam_auth_success" ||
        event_type == "USER_LOGIN" ||
        event_type == "session_opened" ||
        event_type == "session_closed") {
        cout << "[DEBUG] Severity: medium (authentication event)" << endl;
        return "medium";
    }

    // Высокая критичность
    if (event_type == "failed_login" ||
        event_type == "auth_failure" ||
        event_type == "invalid_user" ||
        event_type == "brute_force") {
        cout << "[DEBUG] Severity: high (security issue)" << endl;
        return "high";
    }

    // Для auditd событий
    if (event_type == "SYSCALL" ||
        event_type == "EXECVE" ||
        event_type == "PROCTITLE" ||
        event_type == "USER_ACCT" ||
        event_type == "USER_CMD" ||
        event_type == "USER_LOGIN") {
        cout << "[DEBUG] Severity: medium (audit event)" << endl;
        return "medium";
    }

    // Для AVC (AppArmor/SELinux) - может быть high или medium
    if (event_type == "AVC") {
        cout << "[DEBUG] Severity: medium (AVC/AppArmor event)" << endl;
        return "medium";
    }

    // Средняя критичность
    if (event_type == "sudo_command" ||
        event_type == "user_login" ||
        event_type == "command_execution" ||
        event_type == "system_call" ||
        event_type == "ssh_event" ||
        event_type == "session_opened" ||
        event_type == "session_closed") {
        cout << "[DEBUG] Severity: medium" << endl;
        return "medium";
    }

    // shell_command - проверяем содержимое
    if (event_type == "shell_command") {
        string line_lower = log_line;
        transform(line_lower.begin(), line_lower.end(), line_lower.begin(), ::tolower);

        if (line_lower.find("sudo") != string::npos ||
            line_lower.find("rm -rf") != string::npos ||
            line_lower.find("chmod 777") != string::npos ||
            line_lower.find("/etc/shadow") != string::npos ||
            line_lower.find("passwd") != string::npos) {
            cout << "[DEBUG] Shell command severity: medium (dangerous command)" << endl;
            return "medium";
        }
        cout << "[DEBUG] Shell command severity: low" << endl;
        return "low";
    }

    // Низкая критичность по умолчанию
    cout << "[DEBUG] Severity: low (default)" << endl;
    return "low";
}

bool EventProcessor::isTimestampOrInvalidUsername(const string& str) {
    if (str.empty() || str == "unknown") {
        return false;
    }
    
    // 1. Если это просто число (UID), это НЕ timestamp
    bool all_digits = !str.empty();
    for (char c : str) {
        if (!isdigit(c)) {
            all_digits = false;
            break;
        }
    }
    
    // Числа меньше 100000 - это UID, а не timestamp
    if (all_digits) {
        try {
            long uid = stol(str);
            if (uid >= 0 && uid < 100000) {
                return false; // Это UID, не timestamp
            }
        } catch (...) {
            // Продолжаем проверку
        }
    }
    
    // 2. Проверяем паттерны timestamp (улучшенная версия)
    // Варианты:
    // - 2025-12-31T02:50:35
    // - 2025-12-31T02:50
    // - 2025-12-31T02
    // - 2025-12-31
    // - 02:50:35
    
    // Проверяем общие паттерны timestamp
    regex timestamp_patterns[] = {
        regex(R"(\d{4}-\d{2}-\d{2}[T ]?\d{2}:\d{2}:\d{2})"),  // Полный ISO
        regex(R"(\d{4}-\d{2}-\d{2}[T ]?\d{2}:\d{2})"),         // Без секунд
        regex(R"(\d{4}-\d{2}-\d{2}[T ]?\d{2})"),              // Только дата и час
        regex(R"(\d{4}-\d{2}-\d{2})"),                        // Только дата
        regex(R"(\d{2}:\d{2}:\d{2})"),                        // Только время
        regex(R"(\d{10,})"),                                  // Epoch > 10 цифр
        regex(R"(\d+\.\d+)")                                  // Epoch с точкой
    };
    
    for (const auto& pattern : timestamp_patterns) {
        if (regex_match(str, pattern)) {
            cout << "[VALIDATE] String matches timestamp pattern: " << str << endl;
            return true;
        }
    }
    
    // 3. Проверяем частичные совпадения с timestamp
    // Если строка содержит и дефисы, и двоеточия, и цифры - это похоже на timestamp
    if (str.find('-') != string::npos && 
        (str.find(':') != string::npos || str.find('T') != string::npos) &&
        str.length() >= 8) {
        
        // Проверяем, что начинается с цифр (год)
        if (str.length() >= 4 && isdigit(str[0]) && isdigit(str[1]) && 
            isdigit(str[2]) && isdigit(str[3])) {
            cout << "[VALIDATE] String looks like timestamp (has - and :/T): " << str << endl;
            return true;
        }
    }
    
    // 4. Проверяем Epoch timestamps (большие числа)
    if (all_digits && str.length() > 8) {
        try {
            long long timestamp = stoll(str);
            // Проверяем, похоже ли на timestamp (обычно > 1000000000 для современных дат)
            if (timestamp > 1000000000 && timestamp < 5000000000) {
                cout << "[VALIDATE] String is epoch timestamp: " << str << endl;
                return true;
            }
        } catch (...) {
            // Не число
        }
    }
    
    return false;
}

string EventProcessor::validateAndFixUsername(const string& username, const string& log_line) {
    if (username.empty() || username == "unknown") {
        return username;
    }
    
    // ИСПРАВЛЕНИЕ: Проверяем, не является ли username путем к файлу
    if (username.find('/') != string::npos) {
        cout << "[VALIDATE] Username looks like a file path: " << username << endl;
        
        // Пробуем извлечь последний компонент пути
        size_t last_slash = username.find_last_of('/');
        if (last_slash != string::npos && last_slash + 1 < username.length()) {
            string filename = username.substr(last_slash + 1);
            
            // Проверяем, может это исполняемый файл (firefox, bash и т.д.)
            if (filename.find('.') == string::npos && filename.length() > 1) {
                cout << "[VALIDATE] Extracted filename as potential process: " << filename << endl;
                // Это процесс, а не пользователь
                return "unknown";
            }
        }
        
        return "unknown";
    }
    
    // Проверяем, не является ли username timestamp'ом
    if (isTimestampOrInvalidUsername(username)) {
        cout << "[VALIDATE] Invalid username detected: " << username << endl;
        
        // Пробуем извлечь корректное имя из log_line
        string new_user = extractUser(log_line);
        if (!new_user.empty() && new_user != "unknown" && 
            !isTimestampOrInvalidUsername(new_user)) {
            cout << "[VALIDATE] Found valid alternative: " << new_user << endl;
            return new_user;
        }
        
        return "unknown";
    }
    
    // ИСПРАВЛЕНИЕ: Разрешаем пробелы в именах пользователей для случаев типа "invalid user testuser"
    // Но заменяем пробелы на подчеркивания для корректного JSON
    if (username.find(' ') != string::npos) {
        cout << "[VALIDATE] Username contains spaces: " << username << endl;
        
        // Проверяем, не является ли это фразой типа "invalid user testuser"
        // Если да, то преобразуем пробелы в подчеркивания
        string cleaned = username;
        size_t pos = 0;
        while ((pos = cleaned.find(' ', pos)) != string::npos) {
            cleaned.replace(pos, 1, "_");
            pos += 1;
        }
        
        cout << "[VALIDATE] Converted spaces to underscores: " << cleaned << endl;
        return cleaned;
    }
    
    // Проверяем на наличие других недопустимых символов
    for (char c : username) {
        if (!isalnum(c) && c != '_' && c != '-' && c != '.' && c != '@') {
            cout << "[VALIDATE] Username contains invalid character '" << c << "': " << username << endl;
            
            // Пробуем очистить
            string cleaned;
            for (char ch : username) {
                if (isalnum(ch) || ch == '_' || ch == '-' || ch == '.' || ch == '@') {
                    cleaned += ch;
                }
            }
            
            if (!cleaned.empty()) {
                cout << "[VALIDATE] Cleaned to: " << cleaned << endl;
                return cleaned;
            }
            
            return "unknown";
        }
    }
    
    return username;  // Все ок
}

string EventProcessor::extractUser(const string& log_line) {
    cout << "[EXTRACT_USER] Line: " << log_line.substr(0, 100) << endl;

    // ИСПРАВЛЕНИЕ: Проверяем, не является ли строка только timestamp
    // Паттерн: 2025-12-31T03:23:48.544933+07:00
    regex timestamp_only_regex("^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}\\.\\d+[+-]\\d{2}:\\d{2}$");
    if (regex_match(log_line, timestamp_only_regex)) {
        cout << "[EXTRACT_USER] Line is only timestamp, skipping" << endl;
        return "unknown";
    }

    // ИСПРАВЛЕНИЕ 1: Для PROCTITLE событий - ищем UID/auid
    if (log_line.find("type=PROCTITLE") != string::npos) {
        cout << "[EXTRACT_USER] Processing PROCTITLE event" << endl;
        
        // Ищем числовой UID/auid в формате uid=1000 или auid=1000
        regex numeric_uid_regex("\\b(?:auid|uid)=([0-9]+)");
        smatch match;
        
        if (regex_search(log_line, match, numeric_uid_regex) && match.size() > 1) {
            string uid_str = match[1].str();
            cout << "[EXTRACT_USER] PROCTITLE: Found numeric UID: " << uid_str << endl;
            
            // Преобразуем числовой UID в имя пользователя если можем
            try {
                long uid = stol(uid_str);
                if (uid == 0) {
                    return "root";
                } else if (uid < 1000) {
                    // Системный UID, оставляем как uid_номер
                    return "uid_" + uid_str;
                } else if (uid < 100000) {
                    // Нормальный пользовательский UID, пробуем получить имя
                    struct passwd* pw = getpwuid(uid);
                    if (pw != nullptr && pw->pw_name != nullptr) {
                        string username = pw->pw_name;
                        if (!username.empty()) {
                            cout << "[EXTRACT_USER] Mapped UID " << uid_str << " to username: " << username << endl;
                            return username;
                        }
                    }
                    return "uid_" + uid_str;
                } else {
                    // Слишком большой для UID (вероятно PID)
                    cout << "[EXTRACT_USER] UID too large (PID?): " << uid_str << endl;
                    return "unknown";
                }
            } catch (...) {
                return "uid_" + uid_str;
            }
        } else {
            // ИСПРАВЛЕНИЕ: Если не нашли uid=, пробуем найти в msg=audit(...)
            // Пример: msg=audit(1767127193.020:3427)
            cout << "[EXTRACT_USER] PROCTITLE: No UID found, checking for session/pid" << endl;
            
            // Ищем pid= в строке
            regex pid_regex("\\bpid=([0-9]+)");
            if (regex_search(log_line, match, pid_regex) && match.size() > 1) {
                string pid_str = match[1].str();
                cout << "[EXTRACT_USER] PROCTITLE: Found PID: " << pid_str << endl;
                
                // Для пустых PROCTITLE это может быть системный вызов
                // Проверяем, может ли быть ses= (session)
                regex ses_regex("\\bses=([0-9]+)");
                if (regex_search(log_line, match, ses_regex) && match.size() > 1) {
                    string ses_str = match[1].str();
                    cout << "[EXTRACT_USER] PROCTITLE: Found session: " << ses_str << endl;
                    return "session_" + ses_str;
                }
                
                return "pid_" + pid_str;
            }
            
            cout << "[EXTRACT_USER] PROCTITLE: No UID, PID or session found" << endl;
        }
        return "unknown"; // Для PROCTITLE без UID
    }

    // 1. AUDITD формат: UID="Ilyinykh" или AUID="Ilyinykh" (с кавычками!)
    // Ищем в формате: UID="Ilyinykh" или AUID="Ilyinykh" или FSUID="Ilyinykh"
    regex auditd_uid_named_regex("\\b(?:AUID|UID|FSUID)=\"([^\"]+)\"");
    smatch match;
    if (regex_search(log_line, match, auditd_uid_named_regex) && match.size() > 1) {
        string user = match[1].str();
        
        // ИСПРАВЛЕНИЕ 2: Проверяем, что это не путь к файлу
        if (user.find('/') != string::npos) {
            cout << "[EXTRACT_USER] Ignoring path-like user: " << user << endl;
        } else if (user == "Ilyinykh") {
            cout << "[EXTRACT_USER] Found named user: " << user << endl;
            return user;
        }
        
        if (user == "root") {
            cout << "[EXTRACT_USER] Found root user: " << user << endl;
            return "root";
        }
        
        if (user == "unset" || user == "(unknown)" || user == "-1") {
            // Пропускаем
        } else if (!isTimestampOrInvalidUsername(user)) {
            cout << "[EXTRACT_USER] Found via auditd named UID: " << user << endl;
            return user;
        }
    }

    // 2. Также ищем в формате: AUID="Ilyinykh" UID="Ilyinykh" (полные слова)
    regex full_uid_regex("\\b(?:AUID|UID|FSUID|OUID)=\"([^\"]+)\"");
    if (regex_search(log_line, match, full_uid_regex) && match.size() > 1) {
        string user = match[1].str();
        if (!user.empty() && user != "root" && user != "unset" && user != "(unknown)" &&
            !isTimestampOrInvalidUsername(user)) {
            cout << "[EXTRACT_USER] Found via quoted UID (full): " << user << endl;
            return user;
        }
    }

    // 3. AUDITD формат с числовыми значениями: uid=1000 или auid=1000
    regex auditd_user_regex("\\b(?:auid|uid|user)=(\\S+)");
    if (regex_search(log_line, match, auditd_user_regex) && match.size() > 1) {
        string user = match[1].str();
        
        // Преобразуем числовые UID
        if (user == "0") {
            cout << "[EXTRACT_USER] UID 0 -> root" << endl;
            return "root";
        }
        
        // Проверяем валидность
        if (user != "unset" && user != "-1" && user != "(unknown)") {
            // Если это число (UID), принимаем его
            bool is_number = !user.empty();
            for (char c : user) {
                if (!isdigit(c)) {
                    is_number = false;
                    break;
                }
            }
            
            if (is_number) {
                // Это числовой UID
                try {
                    long uid = stol(user);
                    if (uid == 0) {
                        return "root";
                    } else if (uid < 1000) {
                        cout << "[EXTRACT_USER] Found system UID: " << user << endl;
                        return "uid_" + user;
                    } else if (uid < 100000) {
                        // Пробуем получить имя пользователя
                        struct passwd* pw = getpwuid(uid);
                        if (pw != nullptr && pw->pw_name != nullptr) {
                            string username = pw->pw_name;
                            if (!username.empty()) {
                                cout << "[EXTRACT_USER] Mapped UID " << user << " to username: " << username << endl;
                                return username;
                            }
                        }
                        cout << "[EXTRACT_USER] Found numeric UID: " << user << endl;
                        return "uid_" + user;
                    } else {
                        // Слишком большое для UID
                        cout << "[EXTRACT_USER] Too large for UID (PID?): " << user << endl;
                        return "unknown";
                    }
                } catch (...) {
                    cout << "[EXTRACT_USER] Found numeric UID (invalid): " << user << endl;
                    return "uid_" + user;
                }
            } else if (!isTimestampOrInvalidUsername(user)) {
                cout << "[EXTRACT_USER] Found via auditd: " << user << endl;
                return user;
            }
        }
    }

    // 4. Дополнительная проверка для графических процессов
    // Если видим процессы типа firefox, gnome-shell, но не нашли пользователя
    // Ищем ближайший UID= или AUID= в той же строке
    if (log_line.find("firefox") != string::npos || 
        log_line.find("gnome-shell") != string::npos ||
        log_line.find("chrome") != string::npos) {
        
        // Сначала ищем в формате UID="Ilyinykh"
        size_t uid_pos = log_line.find("UID=\"");
        if (uid_pos != string::npos) {
            size_t start = uid_pos + 5;
            size_t end = log_line.find('"', start);
            if (end != string::npos) {
                string user = log_line.substr(start, end - start);
                if (!user.empty() && user != "unset" && user != "(unknown)" &&
                    !isTimestampOrInvalidUsername(user)) {
                    cout << "[EXTRACT_USER] Found for GUI process (UID): " << user << endl;
                    return user;
                }
            }
        }
        
        // Ищем AUID="Ilyinykh"
        size_t auid_pos = log_line.find("AUID=\"");
        if (auid_pos != string::npos) {
            size_t start = auid_pos + 6;
            size_t end = log_line.find('"', start);
            if (end != string::npos) {
                string user = log_line.substr(start, end - start);
                if (!user.empty() && user != "unset" && user != "(unknown)" &&
                    !isTimestampOrInvalidUsername(user)) {
                    cout << "[EXTRACT_USER] Found for GUI process (AUID): " << user << endl;
                    return user;
                }
            }
        }
        
        // Ищем в конце лога (часто там указаны имена пользователей)
        // Например: ... AUID="Ilyinykh" UID="Ilyinykh" GID="user" EUID="Ilyinykh"
        size_t last_quoted = log_line.rfind('"');
        if (last_quoted != string::npos && last_quoted > 10) {
            size_t second_last_quote = log_line.rfind('"', last_quoted - 1);
            if (second_last_quote != string::npos) {
                string potential_user = log_line.substr(second_last_quote + 1, 
                                                       last_quoted - second_last_quote - 1);
                if (!potential_user.empty() && potential_user.length() < 50 &&
                    potential_user != "root" && potential_user != "unset" &&
                    !isTimestampOrInvalidUsername(potential_user)) {
                    cout << "[EXTRACT_USER] Found for GUI process (last quoted): " << potential_user << endl;
                    return potential_user;
                }
            }
        }
        
        cout << "[EXTRACT_USER] GUI process detected but no user found" << endl;
    }

    // 5. SSH форматы
    if (log_line.find("Failed password for ") != string::npos) {
        size_t start = log_line.find("Failed password for ") + 20;
        size_t end = log_line.find(" from ", start);
        if (end != string::npos) {
            string user = log_line.substr(start, end - start);
            if (!isTimestampOrInvalidUsername(user)) {
                cout << "[EXTRACT_USER] Found via SSH failed: " << user << endl;
                return user;
            }
        }
    }

    // 6. Формат: "Accepted password for root"
    if (log_line.find("Accepted password for ") != string::npos) {
        size_t start = log_line.find("Accepted password for ") + 22;
        size_t end = log_line.find(" ", start);
        if (end == string::npos) end = log_line.length();
        string user = log_line.substr(start, end - start);
        if (!isTimestampOrInvalidUsername(user)) {
            cout << "[EXTRACT_USER] Found via SSH accepted: " << user << endl;
            return user;
        }
    }

    // 7. Формат "Invalid user hacker"
    if (log_line.find("Invalid user ") != string::npos) {
        size_t start = log_line.find("Invalid user ") + 13;
        size_t end = log_line.find(" ", start);
        if (end == string::npos) end = log_line.length();
        
        string potential_user = log_line.substr(start, end - start);
        if (!potential_user.empty() && !isTimestampOrInvalidUsername(potential_user)) {
            cout << "[EXTRACT_USER] Found via Invalid user: " << potential_user << endl;
            return potential_user;
        }
    }

    // 8. SUDO форматы
    if (log_line.find("sudo:") != string::npos) {
        size_t user_pos = log_line.find("USER=");
        if (user_pos != string::npos) {
            size_t start = user_pos + 5;
            size_t end = log_line.find(" ", start);
            if (end == string::npos) end = log_line.find(";", start);
            if (end == string::npos) end = log_line.length();

            string user = log_line.substr(start, end - start);
            if (!isTimestampOrInvalidUsername(user)) {
                cout << "[EXTRACT_USER] Found via sudo USER=: " << user << endl;
                return user;
            }
        }

        if (log_line.find("session opened for user ") != string::npos) {
            size_t start = log_line.find("session opened for user ") + 24;
            size_t end = log_line.find(" ", start);
            if (end == string::npos) end = log_line.length();

            string user = log_line.substr(start, end - start);
            if (!isTimestampOrInvalidUsername(user)) {
                cout << "[EXTRACT_USER] Found via sudo session: " << user << endl;
                return user;
            }
        }
    }

    // 9. PAM форматы
    size_t user_eq_pos = log_line.find("user=");
    if (user_eq_pos != string::npos) {
        size_t start = user_eq_pos + 5;
        size_t end = log_line.find(" ", start);
        if (end == string::npos) end = log_line.length();

        string user = log_line.substr(start, end - start);
        if (!user.empty() && user != " " && user != "\n" && 
            !isTimestampOrInvalidUsername(user)) {
            cout << "[EXTRACT_USER] Found via user=: " << user << endl;
            return user;
        }
    }

    cout << "[EXTRACT_USER] No user found, returning 'unknown'" << endl;
    return "unknown";
}

string EventProcessor::extractProcess(const string& log_line) {
    cout << "[EXTRACT_PROCESS] Line: " << log_line.substr(0, 100) << endl;

    // 1. AUDITD формат: exe="/usr/bin/bash"
    regex auditd_exe_regex("\\bexe=\"([^\"]+)\"");
    smatch match;
    if (regex_search(log_line, match, auditd_exe_regex) && match.size() > 1) {
        string exe = match[1].str();
        size_t last_slash = exe.find_last_of('/');
        if (last_slash != string::npos) {
            string process = exe.substr(last_slash + 1);
            cout << "[EXTRACT_PROCESS] Found via auditd exe: " << process << endl;
            return process;
        }
        cout << "[EXTRACT_PROCESS] Found via auditd exe (no slash): " << exe << endl;
        return exe;
    }

    // 2. SYSLOG формат: sshd[1234]: ...
    regex syslog_process_regex("^(\\S+?)\\[\\d+\\]:");
    if (regex_search(log_line, match, syslog_process_regex) && match.size() > 1) {
        string process = match[1].str();
        cout << "[EXTRACT_PROCESS] Found via syslog format: " << process << endl;
        return process;
    }

    // 3. Из COMMAND= в auditd
    if (log_line.find("COMMAND=") != string::npos) {
        size_t start = log_line.find("COMMAND=") + 8;
        string rest = log_line.substr(start);

        // Убираем кавычки если есть
        if (!rest.empty() && rest[0] == '"') {
            size_t end_quote = rest.find('"', 1);
            if (end_quote != string::npos) {
                string command = rest.substr(1, end_quote - 1);
                // Берем только первую часть команды (программу)
                size_t space_pos = command.find(' ');
                if (space_pos != string::npos) {
                    command = command.substr(0, space_pos);
                }
                // Убираем путь если есть
                size_t slash_pos = command.find_last_of('/');
                if (slash_pos != string::npos) {
                    command = command.substr(slash_pos + 1);
                }
                cout << "[EXTRACT_PROCESS] Found via COMMAND=: " << command << endl;
                return command;
            }
        }
    }

    // 4. По типу события
    if (log_line.find("sshd") != string::npos) {
        cout << "[EXTRACT_PROCESS] Assuming sshd from context" << endl;
        return "sshd";
    }
    if (log_line.find("sudo") != string::npos) {
        cout << "[EXTRACT_PROCESS] Assuming sudo from context" << endl;
        return "sudo";
    }
    if (log_line.find("login") != string::npos) {
        cout << "[EXTRACT_PROCESS] Assuming login from context" << endl;
        return "login";
    }
    if (log_line.find("bash") != string::npos || log_line.find(".bash_history") != string::npos) {
        cout << "[EXTRACT_PROCESS] Assuming bash from context" << endl;
        return "bash";
    }

    // 5. Ищем слово перед первым пробелом в начале строки
    size_t first_space = log_line.find(' ');
    if (first_space != string::npos && first_space > 0 && first_space < 50) {
        string potential_process = log_line.substr(0, first_space);
        // Проверяем, что это похоже на имя процесса
        if (!potential_process.empty() &&
            potential_process.find('[') == string::npos &&
            potential_process.find(':') == string::npos &&
            !isTimestampOrInvalidUsername(potential_process)) {
            cout << "[EXTRACT_PROCESS] Found via first word: " << potential_process << endl;
            return potential_process;
        }
    }

    cout << "[EXTRACT_PROCESS] No process found, returning 'unknown'" << endl;
    return "unknown";
}

string EventProcessor::extractCommand(const string& log_line) {
    regex auditd_cmd_regex("\\bcmd=\"([^\"]+)\"");
    smatch match;
    if (regex_search(log_line, match, auditd_cmd_regex) && match.size() > 1) {
        return match[1].str();
    }

    if (log_line.find("/.bash_history") != string::npos) {
        return log_line;
    }

    if (log_line.find("COMMAND=") != string::npos) {
        size_t start = log_line.find("COMMAND=") + 8;
        size_t end = log_line.find(" ", start);
        if (end == string::npos) end = log_line.length();
        return log_line.substr(start, end - start);
    }

    return "";
}

string EventProcessor::extractAuditdField(const string& log_line, const string& field) {
    string pattern = "\\b" + field + "=([^\\s\"]+|\"[^\"]+\")";
    regex field_regex(pattern);
    smatch match;

    if (regex_search(log_line, match, field_regex) && match.size() > 1) {
        string value = match[1].str();
        
        // ИСПРАВЛЕНИЕ: Удаляем кавычки, если они есть
        if (value.length() >= 2) {
            if (value[0] == '"' && value[value.length()-1] == '"') {
                value = value.substr(1, value.length() - 2);
            }
            // Также удаляем одиночные кавычки
            if (value[0] == '\'' && value[value.length()-1] == '\'') {
                value = value.substr(1, value.length() - 2);
            }
        }
        
        // ИСПРАВЛЕНИЕ: Обрабатываем escaped кавычки
        size_t pos = 0;
        while ((pos = value.find("\\\"", pos)) != string::npos) {
            value.replace(pos, 2, "\"");
            pos += 1;
        }
        
        return value;
    }

    return "";
}

string EventProcessor::normalizeTimestamp(const string& timestamp) {
    cout << "[NORMALIZE] Input: '" << timestamp << "'" << endl;

    if (timestamp.empty()) {
        time_t now = time(nullptr);
        struct tm* gm_time = gmtime(&now);
        char buffer[100];
        strftime(buffer, sizeof(buffer), "%Y-%m-%dT%H:%M:%SZ", gm_time);
        return string(buffer);
    }

    // Уже правильный ISO формат с Z?
    if (timestamp.length() >= 20 && timestamp[4] == '-' && timestamp[7] == '-' &&
        timestamp[10] == 'T' && timestamp[13] == ':' && timestamp[16] == ':' &&
        timestamp[19] == 'Z') {
        cout << "[NORMALIZE] Already ISO with Z" << endl;
        return timestamp;
    }

    // ISO с часовым поясом? (2025-12-28T00:22:24.289115+07:00)
    if (timestamp.length() >= 25 && timestamp.find('+') != string::npos) {
        size_t plus_pos = timestamp.find('+');
        if (plus_pos != string::npos && plus_pos > 19) {
            cout << "[NORMALIZE] ISO with timezone, converting to UTC" << endl;
            // TODO: Здесь нужно правильно конвертировать часовой пояс
            // Пока просто обрезаем часовой пояс и добавляем Z
            string datetime_part = timestamp.substr(0, plus_pos);
            // Убираем миллисекунды если есть
            size_t dot_pos = datetime_part.find('.');
            if (dot_pos != string::npos) {
                datetime_part = datetime_part.substr(0, dot_pos);
            }
            return datetime_part + "Z";
        }
    }

    // ISO формат без Z и без часового пояса? (2025-12-28T10:30:00)
    if (timestamp.length() >= 19 && timestamp[4] == '-' && timestamp[7] == '-' &&
        timestamp[10] == 'T' && timestamp[13] == ':' && timestamp[16] == ':') {
        cout << "[NORMALIZE] ISO without Z/timezone, adding Z" << endl;
        return timestamp + "Z";
    }

    // Epoch с точкой (1703831400.123)
    if (timestamp.find('.') != string::npos) {
        try {
            double epoch = stod(timestamp);
            time_t t = static_cast<time_t>(epoch);
            struct tm* gm_time = gmtime(&t);
            char buffer[100];
            strftime(buffer, sizeof(buffer), "%Y-%m-%dT%H:%M:%SZ", gm_time);
            cout << "[NORMALIZE] Epoch decimal -> " << buffer << endl;
            return string(buffer);
        } catch (...) {
            // continue
        }
    }

    // Epoch целое
    if (!timestamp.empty() && isdigit(timestamp[0])) {
        try {
            time_t t = static_cast<time_t>(stoll(timestamp));
            struct tm* gm_time = gmtime(&t);
            char buffer[100];
            strftime(buffer, sizeof(buffer), "%Y-%m-%dT%H:%M:%SZ", gm_time);
            cout << "[NORMALIZE] Epoch integer -> " << buffer << endl;
            return string(buffer);
        } catch (...) {
            // continue
        }
    }

    // Старый syslog формат (Dec 28 10:27:09)
    struct tm tm_time = {};
    if (strptime(timestamp.c_str(), "%b %d %H:%M:%S", &tm_time)) {
        time_t now = time(nullptr);
        struct tm* current_tm = localtime(&now);

        tm_time.tm_year = current_tm->tm_year;
        tm_time.tm_mon = current_tm->tm_mon;
        tm_time.tm_isdst = -1;

        time_t event_time = mktime(&tm_time);

        // Если в будущем - значит прошлый год
        if (event_time > now) {
            tm_time.tm_year = current_tm->tm_year - 1;
            event_time = mktime(&tm_time);
        }

        struct tm* gm_time = gmtime(&event_time);
        char buffer[100];
        strftime(buffer, sizeof(buffer), "%Y-%m-%dT%H:%M:%SZ", gm_time);
        cout << "[NORMALIZE] Old syslog -> " << buffer << endl;
        return string(buffer);
    }

    // Fallback: текущее время
    time_t now = time(nullptr);
    struct tm* gm_time = gmtime(&now);
    char buffer[100];
    strftime(buffer, sizeof(buffer), "%Y-%m-%dT%H:%M:%SZ", gm_time);
    cout << "[NORMALIZE] Fallback -> " << buffer << endl;
    return string(buffer);
}

void EventProcessor::testParsing() {
    cout << "\n=== ТЕСТИРОВАНИЕ ПАРСИНГА ===\n" << endl;
    
    vector<pair<string, string>> test_cases = {
        // {source, log_line}
        {"syslog", "Dec 31 10:30:00 ubuntu sshd[1234]: Accepted password for root from 192.168.1.1 port 22 ssh2"},
        {"syslog", "Dec 31 10:31:00 ubuntu sudo: pam_unix(sudo:session): session opened for user admin"},
        {"syslog", "2025-12-31T01:19:45.260876+07:00 ubuntu pipewire[987]: Some message"},
        {"auditd", "type=USER_LOGIN msg=audit(1704024000.123:456): pid=1234 uid=0 auid=1000 ses=1 msg='uid=1000 exe=\"/usr/bin/bash\" hostname=? addr=? terminal=pts/0 res=success'"},
        {"auth", "Dec 31 10:32:00 ubuntu sshd[1235]: Failed password for invalid user testuser from 192.168.1.2 port 12345 ssh2"},
        {"bash_history", "sudo apt update"},
        {"bash_history_user", "rm -rf /tmp/test"}
    };
    
    string test_agent_id = "test-agent-01";
    
    for (size_t i = 0; i < test_cases.size(); i++) {
        cout << "\n--- Тест " << (i+1) << " ---" << endl;
        cout << "Источник: " << test_cases[i].first << endl;
        cout << "Лог: " << test_cases[i].second << endl;
        
        SecurityEvent event = processLogLine(
            test_cases[i].first,
            test_cases[i].second,
            test_agent_id
        );
        
        cout << "\nРезультат парсинга:" << endl;
        cout << "  Timestamp: " << event.timestamp << endl;
        cout << "  Event Type: " << event.event_type << endl;
        cout << "  Severity: " << event.severity << endl;
        cout << "  User: " << event.user << endl;
        cout << "  Process: " << event.process << endl;
        cout << "  Command: " << event.command << endl;
        cout << "  Source: " << event.source << endl;
        cout << "  Hostname: " << event.hostname << endl;
        
        // Проверяем критичные поля
        bool success = true;
        
        if (event.timestamp.empty() || event.timestamp.find("T") == string::npos) {
            cout << "  ❌ ОШИБКА: Неправильный timestamp!" << endl;
            success = false;
        }
        
        if (event.user == "unknown" || event.user.empty()) {
            cout << "  ⚠️  ПРЕДУПРЕЖДЕНИЕ: Пользователь не определен" << endl;
        } else if (isTimestampOrInvalidUsername(event.user)) {
            cout << "  ❌ ОШИБКА: Пользователь похож на timestamp: " << event.user << endl;
            success = false;
        }
        
        if (event.event_type == "system_event") {
            cout << "  ⚠️  ПРЕДУПРЕЖДЕНИЕ: Общий тип события (возможно нужно улучшить парсинг)" << endl;
        }
        
        if (success) {
            cout << "  ✅ УСПЕХ: Парсинг корректен" << endl;
        }
    }
    
    cout << "\n=== КОНЕЦ ТЕСТИРОВАНИЯ ===\n" << endl;
}

void EventProcessor::validateEvent(const SecurityEvent& event, const string& context) {
    cout << "\n[VALIDATE] Проверка события (" << context << "):" << endl;
    cout << "  Source: " << event.source << endl;
    cout << "  Raw log (первые 100 символов): " << event.raw_log.substr(0, min(event.raw_log.length(), 100ul)) << endl;
    
    vector<string> errors;
    vector<string> warnings;
    
    // Проверка timestamp
    if (event.timestamp.empty()) {
        errors.push_back("Пустой timestamp");
    } else if (event.timestamp.find("T") == string::npos || 
               event.timestamp.find(":") == string::npos ||
               event.timestamp.find("-") == string::npos) {
        errors.push_back("Неправильный формат timestamp: " + event.timestamp);
    } else if (event.timestamp.length() < 19) { // Минимально: YYYY-MM-DDTHH:MM:SS
        errors.push_back("Слишком короткий timestamp: " + event.timestamp);
    }
    
    // Проверка пользователя
    if (event.user.empty()) {
        errors.push_back("Пустое имя пользователя");
    } else if (event.user == "unknown") {
        warnings.push_back("Пользователь не определен");
    } else if (isTimestampOrInvalidUsername(event.user)) {
        errors.push_back("Имя пользователя похоже на timestamp: " + event.user);
    } else if (event.user.length() > 32) {
        warnings.push_back("Слишком длинное имя пользователя: " + event.user.substr(0, 32) + "...");
    }
    
    // Проверка типа события
    if (event.event_type.empty()) {
        errors.push_back("Пустой тип события");
    } else if (event.event_type == "system_event") {
        warnings.push_back("Общий тип события (возможно нужно улучшить парсинг)");
    }
    
    // Проверка severity
    if (event.severity.empty()) {
        errors.push_back("Пустой уровень критичности");
    } else if (event.severity != "low" && event.severity != "medium" && 
               event.severity != "high" && event.severity != "critical") {
        warnings.push_back("Нестандартный уровень критичности: " + event.severity);
    }
    
    // Проверка hostname
    if (event.hostname.empty() || event.hostname == "unknown") {
        warnings.push_back("Хостнейм не определен");
    }
    
    // Проверка process
    if (event.process.empty() || event.process == "unknown") {
        warnings.push_back("Процесс не определен");
    }
    
    // Проверка source
    if (event.source.empty()) {
        errors.push_back("Пустой источник");
    }
    
    // Вывод результатов
    if (!errors.empty()) {
        cout << "  ❌ ОШИБКИ:" << endl;
        for (const string& err : errors) {
            cout << "    - " << err << endl;
        }
    }
    
    if (!warnings.empty()) {
        cout << "  ⚠️  ПРЕДУПРЕЖДЕНИЯ:" << endl;
        for (const string& warn : warnings) {
            cout << "    - " << warn << endl;
        }
    }
    
    if (errors.empty() && warnings.empty()) {
        cout << "  ✅ Событие корректно" << endl;
    }
    
    cout << "  Итог:" << endl;
    cout << "    Timestamp: " << event.timestamp << endl;
    cout << "    User: " << event.user << endl;
    cout << "    Event Type: " << event.event_type << endl;
    cout << "    Severity: " << event.severity << endl;
    cout << "    Process: " << event.process << endl;
    cout << "    Source: " << event.source << endl;
}