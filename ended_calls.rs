/// Returns the Russian noun form used by EndedCallsDialog.
pub fn call_noun(ended_count: i32) -> &'static str {
    if ended_count % 10 == 1 && ended_count % 100 != 11 {
        "звонок"
    } else if (2..=4).contains(&(ended_count % 10))
        && !(12..=14).contains(&(ended_count % 100))
    {
        "звонка"
    } else {
        "звонков"
    }
}

/// Builds the dialog title and message without changing its original wording.
pub fn dialog_text(ended_count: i32, tunnel_up: bool) -> (String, String) {
    let noun = call_noun(ended_count);
    let one = ended_count == 1;
    let title = if one {
        "Звонок VK завершён".to_string()
    } else {
        "Звонки VK завершены".to_string()
    };
    let prefix = if one {
        "1 звонок VK больше не работает: организатор его завершил. ".to_string()
    } else {
        format!("{ended_count} {noun} VK больше не работают: организатор их завершил. ")
    };
    let suffix = match (tunnel_up, one) {
        (true, true) => "Туннель работает на остальных. Создать новый звонок взамен? Он заработает со следующего подключения.",
        (true, false) => "Туннель работает на остальных. Создать новые звонки взамен? Они заработают со следующего подключения.",
        (false, true) => "Создать новый звонок взамен и подключиться?",
        (false, false) => "Создать новые звонки взамен и подключиться?",
    };
    (title, format!("{prefix}{suffix}"))
}

