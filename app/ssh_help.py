"""Translate OpenSSH diagnostics without saving terminal output."""
RULES=[
    ((b'identification has changed',b'host key verification failed',b'no matching host key'),
     'Ключ ПК не подтверждён','Сверьте отпечаток ключа с администратором ПК. До сверки не меняйте сохранённый ключ.'),
    ((b'bad configuration option',b'bad owner or permissions',b'bad permissions',b'load key '),
     'Ошибка настроек SSH','Проверьте конфигурацию SSH и права доступа к ключу на главном сервере.'),
    ((b'permission denied',b'authentication failed',b'no supported authentication',b'no more authentication methods'),
     'Вход отклонён','Проверьте имя пользователя Linux и разрешение на вход по ключу NodeHarbor. Пароль панели для SSH не подходит.'),
    ((b'could not resolve',b'name resolution'),
     'Имя ПК не найдено','Проверьте имя или IP в карточке компьютера и настройки DNS.'),
    ((b'connection refused',),'Порт SSH отклонил запрос','Проверьте, запущена ли служба SSH на ПК и правильно ли указан порт.'),
    ((b'timed out',b'no route',b'unreachable',b'connection reset',b'connection closed by'),
     'Нет ответа по SSH','Проверьте питание ПК, сеть и маршрут ViPNet. Отсутствие ответа ещё не означает, что ПК выключен.'),
    ((b'pty allocation request failed',b'shell request failed'),
     'Терминал запрещён','Попросите администратора проверить разрешение на интерактивный сеанс для этого пользователя.'),
    ((b'not installed',),'OpenSSH не запустился','На сервере откройте «Этот компьютер» и запустите диагностику.'),
]
GENERIC='Не удалось открыть SSH. Проверьте адрес ПК и права доступа к нему.'


def explain(data):
    lower=data.lower()
    for parts,title,action in RULES:
        if any(part in lower for part in parts):
            return title+'. '+action
    return GENERIC
