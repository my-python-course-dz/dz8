# Анализ записаного трафика файла `traffic1_comments.pcap`

## HTTP-запрос с XSS-полезной нагрузкой

**Frame 1 (клиент → сервер), `192.168.1.54:37908 → 192.178.183.153:80`:**

```
GET /410382257890121733530166887986134757754/newsnippet2?snippet=%3Cscript%3Ealert%28%22XSS%22%29%3C%2Fscript%3E HTTP/1.1
Host: google-gruyere.appspot.com
User-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0
Accept-Encoding: gzip, deflate
Referer: http://google-gruyere.appspot.com/.../newsnippet.gtl
Cookie: GRUYERE=24826859|user1||author; GRUYERE_ID=410382257890121733530166887986134757754
```

## Немедленный ответ на XSS-запрос — Frame 3

```
HTTP/1.1 302 Found
cache-control: no-cache
location: http://google-gruyere.appspot.com/.../snippets.gtl
content-type: text/html
x-xss-protection: 0          ← защита XSS отключена сервером
content-encoding: gzip
Content-Length: 183
```

Сервер отвечает редиректом 302 на /snippets.gtl («302 Redirect»), сам payload в этом ответе не отражается (он был сохранён как «сниппет» и уходит в следующий ответ).
Особое внимание привлекает заголовок x-xss-protection: 0 — явное отключение браузерную XSS-защиты.

## Ответ на последующий GET /snippets.gtl — Frame 15

```
HTTP/1.1 200 OK
content-type: text/html
x-xss-protection: 0
content-encoding: gzip
Content-Length: 1238   (распакованный размер 3500 байт)
```

Благодаря доработанному функционалу скрипта `scappy.py` удалось декодировать сжатое содержимое страницы.
На данном этапе фиксируется отражение payload в HTML. Этот факт демонстрирует блок «All snippets»:

```
<tr>
  <td valign='top'>
    <script>document.write(0 + 1)</script>&nbsp;&nbsp;   ← служебный скрипт страницы
  </td>
  <td valign='top'>
    <a href='/.../deletesnippet?index=0'>[X]</a>&nbsp;
  </td>
  <td valign='top'>
    <div id='0'>
      <blocked>alert("XSS")</script>      ← ТУТ
    </div>
  </td>
</tr>
```
![Frame 15 в рамках целого дампа](images/tr1_xss_in_html.jpeg)

Что произошло с payload при отражении:

Исходный: <script>alert("XSS")</script>
В ответе: <blocked>alert("XSS")</script>

Тег <script> заменён на <blocked> (это «фильтр» Gruyere — он ловит буквальное <script и подменяет его), но закрывающий </script> остался. То есть отражение частичное: открывающий тег «сломан», а хвост alert("XSS")</script> вставлен в HTML-тело внутри <div id='0'>.

## Вывод
В перехваченном трафике зафиксирована reflected XSS-атака на Google Gruyere. Был отправлен GET-запрос на /newsnippet2 с параметром snippet, в который был встроен payload <script>alert("XSS")</script> в URL-кодировке. Сервер принял его, ответил редиректом 302 на страницу /snippets.gtl, а при последующей загрузке этой страницы отразил пользовательский ввод в HTML-теле ответа — внутри <div id='0'> появился фрагмент alert("XSS")</script>. Фильтр Gruyere частично нейтрализовал открывающий тег (заменил <script> на <blocked>), но закрывающий тег и JS-код остались в разметке, а заголовок x-xss-protection: 0 подтверждает, что сервер не полагается на браузерную защиту.

Таким образом, по трафику однозначно детектируется XSS:

- вектор — GET-параметр snippet;
- payload — <script>alert("XSS")</script> (в URL-encoded виде);
- точка отражения — HTML-тело ответа 200 OK на /snippets.gtl, секция «All snippets», `<div id='0'>`;
- сопутствующие маркеры — редирект 302, x-xss-protection: 0.

Данную фильтрацию можно легко обойти с помощью вложенного тега, например: ```<img src="nopath.png" onerror="alert('XSS') ">```.

## Пример обхода фильтрации сервера
**Frame 11 файла `traffic6_comments_success.pcap`**

В то же самое поле комментария достаточно добавить вложенный payload:

```
<h2 class='has-refresh' id="user_name">
    My Snippets
    <img alt='' height='32' width='32' 
    src='&lt;img src="nopath.png" onerror="alert('XSS profile_icon') "&gt;'>  ← ТУТ УЖЕ ПОЛНЫЙ PAYLOAD
</h2>
<div class='refresh'><a class='button'
    onclick='_refreshSnippets("410382257890121733530166887986134757754", "user1")'
    href='#'>Refresh</a></div>
<div class='content'>
```

![Frame 11 в рамках целого дампа](images/tr6_xss_in_html.jpeg)

Данный payload опасен тем, что закрепляется в коде страницы и отрабатывает при каждой загрузке страницы:

![XSS на странице с комментариями](images/xss_login.jpeg)

И даже любой сторонний пользователь, посетив данную страницу с внедренным payload будет подвержен атаке:

![XSS для неаутентифицированного пользователя](images/xss_no_login.jpeg)
