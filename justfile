# ssq — сборка и проверка.
#
# Запуск `just` (или `just release`) собирает release-бинарь.

# Собрать release-бинарь (по умолчанию)
release:
    cargo build --release

# Собрать debug-бинарь
build:
    cargo build

# Запустить все тесты
test:
    cargo test

# Удалить артефакты сборки
clean:
    cargo clean
