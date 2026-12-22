import java.io.InputStream;
import java.net.URL;
import javax.net.ssl.HttpsURLConnection;

/** Клиент HTTPS для запуска на эмуляторе через app_process: в образах Android нет curl. */
public final class HttpsCheck {
    public static void main(String[] args) {
        for (String url : args) {
            long started = System.currentTimeMillis();
            String result;
            try {
                HttpsURLConnection c = (HttpsURLConnection) new URL(url).openConnection();
                c.setConnectTimeout(15000);
                c.setReadTimeout(15000);
                int code = c.getResponseCode();
                int total = 0;
                try (InputStream in = c.getInputStream()) {
                    byte[] buffer = new byte[16384];
                    for (int n; (n = in.read(buffer)) > 0; ) total += n;
                }
                result = "OK " + code + ", байт: " + total;
            } catch (Exception e) {
                result = "FAIL " + e;
            }
            System.out.println(url + " " + result + ", мс: " + (System.currentTimeMillis() - started));
        }
    }
}
