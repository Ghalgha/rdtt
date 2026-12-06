use rand::{Rng, thread_rng};

const MALE_FIRST_NAMES: &[&str] = &[
    "Александр", "Алексей", "Андрей", "Антон", "Арсений",
    "Артур", "Артём", "Богдан", "Валерий", "Василий",
    "Виктор", "Владислав", "Глеб", "Григорий", "Даниил",
    "Денис", "Дмитрий", "Евгений", "Егор", "Иван",
    "Игорь", "Илья", "Кирилл", "Леонид", "Максим",
    "Марк", "Матвей", "Михаил", "Никита", "Николай",
    "Олег", "Павел", "Пётр", "Роман", "Руслан",
    "Сергей", "Станислав", "Тимофей", "Фёдор",
];
const FEMALE_FIRST_NAMES: &[&str] = &[
    "Алина", "Алёна", "Анастасия", "Ангелина", "Анна",
    "Вера", "Вероника", "Виктория", "Дарья", "Ева",
    "Екатерина", "Елена", "Елизавета", "Ирина", "Кира",
    "Кристина", "Ксения", "Любовь", "Маргарита", "Марина",
    "Мария", "Милана", "Надежда", "Наталья", "Ольга",
    "Полина", "Светлана", "София", "Татьяна", "Юлия", "Яна",
];
const LAST_NAMES: &[&str] = &[
    "Алексеев", "Андреев", "Антонов", "Баранов", "Белов",
    "Белый", "Бельский", "Беляев", "Борисов", "Васильев",
    "Великий", "Волков", "Воробьёв", "Григорьев", "Давыдов",
    "Егоров", "Жуков", "Зайцев", "Захаров", "Иванов",
    "Калинин", "Ковалёв", "Козлов", "Комаров", "Крамской",
    "Кузнецов", "Кузьмин", "Лебедев", "Макаров", "Медведев",
    "Михайлов", "Морозов", "Никитин", "Николаев", "Новиков",
    "Орлов", "Островский", "Павлов", "Петров", "Покровский",
    "Попов", "Раевский", "Романов", "Семёнов", "Сергеев",
    "Смирнов", "Соколов", "Соловьёв", "Степанов", "Тарасов",
    "Титов", "Толстой", "Трубецкой", "Филиппов", "Фролов",
    "Фёдоров", "Чайковский", "Черный", "Яковлев",
];

pub fn convert_to_female_surname(surname: &str) -> String {
    for suffix in ["ий", "ый", "ой"] {
        if let Some(base) = surname.strip_suffix(suffix) {
            return format!("{base}ая");
        }
    }
    for suffix in ["ов", "ев", "ин", "ын", "ёв"] {
        if surname.ends_with(suffix) { return format!("{surname}а"); }
    }
    surname.to_string()
}

pub fn generate_name() -> String {
    let mut rng = thread_rng();
    let is_female = rng.gen_range(0..2) == 0;
    let first = if is_female {
        FEMALE_FIRST_NAMES[rng.gen_range(0..FEMALE_FIRST_NAMES.len())]
    } else {
        MALE_FIRST_NAMES[rng.gen_range(0..MALE_FIRST_NAMES.len())]
    };
    if rng.r#gen::<f32>() < 0.3 { return first.to_string(); }
    let surname = LAST_NAMES[rng.gen_range(0..LAST_NAMES.len())];
    if is_female {
        format!("{first} {}", convert_to_female_surname(surname))
    } else {
        format!("{first} {surname}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn feminine_surname_rules_match_source() {
        assert_eq!(convert_to_female_surname("Белый"), "Белая");
        assert_eq!(convert_to_female_surname("Иванов"), "Иванова");
        assert_eq!(convert_to_female_surname("Толстой"), "Толстая");
        assert_eq!(convert_to_female_surname("Крамской"), "Крамская");
    }
}
