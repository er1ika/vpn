package io.github.er1ika.localvpn.engine;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.IOException;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import org.junit.Test;

public class AddressFinderTest {
    @Test
    public void coversOnlyInterchangeableServers() {
        assertTrue(AddressFinder.covers("instagram.com"));
        assertTrue(AddressFinder.covers("scontent-arn2-1.cdninstagram.com"));
        assertFalse(AddressFinder.covers("notinstagram.com"));
        assertTrue(AddressFinder.covers("i.ytimg.com"));
        assertFalse(AddressFinder.covers("rr1---sn-abc.googlevideo.com"));
        assertFalse(AddressFinder.covers("maps.googleapis.com"));
        assertTrue(AddressFinder.covers("gateway.discord.gg"));
        assertTrue(AddressFinder.covers("discord.gg"));
        assertTrue(AddressFinder.covers("cdn.discordusercontent.com"));
        assertTrue(AddressFinder.covers("media.discord.media"));
        assertFalse(AddressFinder.covers("rotterdam123.discord.gg"));
    }

    @Test
    public void hostsOfOneClusterShareReplacement() {
        String source = AddressFinder.sourceFor("scontent-arn2-1.cdninstagram.com");
        assertEquals(source, AddressFinder.sourceFor("i.instagram.com"));
        // Про остальные имена неизвестно, обслуживают ли их те же серверы.
        assertEquals("gateway.instagram.com", AddressFinder.sourceFor("gateway.instagram.com"));
        assertEquals("scontent.xx.fbcdn.net", AddressFinder.sourceFor("static.xx.fbcdn.net"));
    }

    @Test
    public void otherSitesAreUntouched() throws Exception {
        byte[] response = {1, 2, 3};
        AddressFinder finder = new AddressFinder(q -> response, q -> {
            throw new AssertionError("лишний запрос");
        }, null);
        assertArrayEquals(response, finder.resolve(DnsMessage.query("example.com")));
    }

    @Test
    public void messages() {
        byte[] query = DnsMessage.query("Example.com");
        assertEquals("example.com", DnsMessage.addressQuestion(query));
        byte[] answer = DnsMessage.answer(query,
                java.util.Collections.singletonList(new byte[] {1, 2, 3, 4}), 300);
        assertArrayEquals(new byte[] {1, 2, 3, 4}, DnsMessage.addresses(answer).get(0));
        assertEquals(300, Packets.readInt(answer, DnsMessage.ttlOffsets(answer)[0]));

        byte[] subnet = DnsMessage.query("example.com", new byte[] {88, (byte) 198, 0, 0});
        assertEquals("example.com", DnsMessage.addressQuestion(subnet));
        assertEquals(query.length + 22, subnet.length);
        query[query.length - 3] = 28; // AAAA
        assertNull(DnsMessage.addressQuestion(query));
    }

    @Test
    public void replacementIsUsedWhenDnsIsEmptyOrClosed() throws Exception {
        for (boolean empty : new boolean[] {true, false}) {
            assertReplacement("discord.com", "162.159.128.233", empty);
            assertReplacement("www.youtube.com", "142.251.154.13", empty);
        }
    }

    private static void assertReplacement(String host, String ip, boolean empty) throws Exception {
        byte[] expected = Packets.intToBytes(EngineConfig.ipToInt(ip));
        AddressFinder finder = new AddressFinder(q -> {
            if (empty) return DnsMessage.answer(q, Collections.emptyList(), 60);
            throw new IOException("DNS закрыт");
        }, q -> {
            throw new AssertionError("внешний DNS не нужен");
        }, null, address -> Arrays.equals(address, expected));
        byte[] response = finder.resolve(DnsMessage.query(host));
        List<byte[]> addresses = DnsMessage.addresses(response);
        assertEquals(1, addresses.size());
        assertArrayEquals(expected, addresses.get(0));
    }

    @Test
    public void alternativesExcludeClosedAndAvoidedAddresses() throws Exception {
        byte[] closed = Packets.intToBytes(EngineConfig.ipToInt("162.159.128.233"));
        byte[] avoided = Packets.intToBytes(EngineConfig.ipToInt("162.159.129.233"));
        AddressFinder finder = new AddressFinder(
                q -> DnsMessage.answer(q, Collections.singletonList(closed), 60),
                q -> {
                    throw new AssertionError("внешний DNS не нужен");
                }, null, address -> !Arrays.equals(address, closed));
        finder.avoid(EngineConfig.ipToInt("162.159.129.233"));
        List<byte[]> addresses = DnsMessage.addresses(
                finder.resolve(DnsMessage.query("discord.com")));
        assertTrue("должны остаться проверенные запасные адреса", addresses.size() > 1);
        for (byte[] address : addresses) {
            assertFalse("закрытый адрес попал в ответ", Arrays.equals(closed, address));
            assertFalse("исключённый адрес попал в ответ", Arrays.equals(avoided, address));
        }
    }

    @Test
    public void nullWorldwideIsAllowed() throws Exception {
        AddressFinder finder = new AddressFinder(q -> {
            throw new IOException("DNS закрыт");
        }, null, null, address -> false);
        finder.reset();
        try {
            finder.resolve(DnsMessage.query("instagram.com"));
            fail("без DNS и без запасных адресов должен быть отказ");
        } catch (IOException expected) {
            // Отказ честно уходит наверх, а не превращается в NullPointerException.
        }
    }

    @Test
    public void telegramSites() throws Exception {
        AddressFinder finder = new AddressFinder(q -> {
            throw new AssertionError("DNS тут не нужен");
        }, q -> null, null);
        for (String site : new String[] {"t.me", "web.telegram.org", "api.telegram.org"}) {
            assertArrayEquals(new byte[] {(byte) 149, (byte) 154, (byte) 167, (byte) 220},
                    DnsMessage.addresses(finder.resolve(DnsMessage.query(site))).get(0));
        }
    }

    @Test
    public void resetDoesNotReuseOldProbeResult() throws Exception {
        byte[] blocked = Packets.intToBytes(EngineConfig.ipToInt("162.159.128.233"));
        java.util.concurrent.CountDownLatch blockedStarted =
                new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch releaseBlocked =
                new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch blockedReturned =
                new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.atomic.AtomicBoolean firstBlocked =
                new java.util.concurrent.atomic.AtomicBoolean(true);
        java.util.concurrent.atomic.AtomicInteger blockedCalls =
                new java.util.concurrent.atomic.AtomicInteger();
        java.util.concurrent.atomic.AtomicReference<Throwable> failure =
                new java.util.concurrent.atomic.AtomicReference<>();
        AddressFinder finder = new AddressFinder(
                q -> DnsMessage.answer(q, Collections.emptyList(), 60),
                q -> DnsMessage.answer(q, Collections.emptyList(), 60), null, address -> {
                    if (Arrays.equals(address, blocked)) {
                        blockedCalls.incrementAndGet();
                        if (firstBlocked.compareAndSet(true, false)) {
                            blockedStarted.countDown();
                            try {
                                releaseBlocked.await();
                            } catch (InterruptedException e) {
                                Thread.currentThread().interrupt();
                            }
                            blockedReturned.countDown();
                            return true;
                        }
                        return false;
                    }
                    return true;
                });
        Thread oldResolve = new Thread(() -> {
            try {
                finder.resolve(DnsMessage.query("discord.com"));
            } catch (Throwable t) {
                failure.set(t);
            }
        });
        oldResolve.setDaemon(true);
        try {
            oldResolve.start();
            assertTrue(blockedStarted.await(5, java.util.concurrent.TimeUnit.SECONDS));
            oldResolve.join(5000);
            assertFalse("старый resolve завис", oldResolve.isAlive());
            assertNull(failure.get());

            finder.reset();
            releaseBlocked.countDown();
            assertTrue(blockedReturned.await(5, java.util.concurrent.TimeUnit.SECONDS));
            // Даем старому worker'у записать результат в кэш до нового resolve.
            Thread.sleep(300);
            byte[] response = finder.resolve(DnsMessage.query("discord.com"));
            List<byte[]> addresses = DnsMessage.addresses(response);
            assertFalse(addresses.isEmpty());
            assertFalse("старый адрес использован повторно",
                    Arrays.equals(blocked, addresses.get(0)));
            assertTrue("новый resolve не проверил адрес заново", blockedCalls.get() >= 2);
        } finally {
            releaseBlocked.countDown();
        }
    }

    @Test
    public void resetDoesNotReturnAddressFromOldNetwork() throws Exception {
        byte[] blocked = Packets.intToBytes(EngineConfig.ipToInt("162.159.128.233"));
        java.util.concurrent.CountDownLatch probeStarted =
                new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch releaseProbe =
                new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.atomic.AtomicBoolean first =
                new java.util.concurrent.atomic.AtomicBoolean(true);
        AddressFinder finder = new AddressFinder(
                q -> DnsMessage.answer(q, Collections.singletonList(blocked), 60),
                q -> {
                    throw new AssertionError("внешний DNS не нужен");
                }, null, address -> {
                    if (first.compareAndSet(true, false)) {
                        probeStarted.countDown();
                        try {
                            releaseProbe.await();
                        } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                        }
                        return true;
                    }
                    return false;
                });
        java.util.concurrent.atomic.AtomicReference<byte[]> result =
                new java.util.concurrent.atomic.AtomicReference<>();
        java.util.concurrent.atomic.AtomicReference<Throwable> failure =
                new java.util.concurrent.atomic.AtomicReference<>();
        Thread oldResolve = new Thread(() -> {
            try {
                result.set(finder.resolve(DnsMessage.query("discord.com")));
            } catch (Throwable t) {
                failure.set(t);
            }
        });
        oldResolve.setDaemon(true);
        try {
            oldResolve.start();
            assertTrue(probeStarted.await(5, java.util.concurrent.TimeUnit.SECONDS));
            finder.reset();
            releaseProbe.countDown();
            oldResolve.join(5000);
            assertFalse(oldResolve.isAlive());
            if (failure.get() == null) {
                assertFalse("старый ответ вернулся после смены сети",
                        Arrays.equals(blocked, DnsMessage.addresses(result.get()).get(0)));
            } else {
                assertTrue(failure.get() instanceof IOException);
            }
        } finally {
            releaseProbe.countDown();
            oldResolve.join(5000);
        }
    }

    @Test
    public void relaysAreOnlyForClosedSites() throws Exception {
        for (String host : new String[] {"chatgpt.com", "ab.chatgpt.com", "gemini.google.com"}) {
            assertTrue(host, Relays.covers(host));
        }
        for (String host : new String[] {"google.com", "accounts.google.com", "notchatgpt.com",
            "com", "youtube.com", "sberbank.ru", "discord.com", "instagram.com"}) {
            assertFalse(host, Relays.covers(host));
        }

        int[] asked = {0};
        Relays relays = new Relays(q -> {
            asked[0]++;
            throw new java.io.IOException("не отвечает");
        });
        byte[] own = {5, 6, 7, 8};
        AddressFinder finder = new AddressFinder(
                q -> DnsMessage.answer(q, java.util.Collections.singletonList(own), 60),
                q -> null, relays);
        // Без посредников сайт получает обычный адрес, а их DNS какое-то время не спрашиваем.
        for (int i = 0; i < 3; i++) {
            assertArrayEquals(own, DnsMessage.addresses(
                    finder.resolve(DnsMessage.query("chatgpt.com"))).get(0));
        }
        finder.resolve(DnsMessage.query("example.com"));
        assertEquals(1, asked[0]);
        finder.reset();
        finder.resolve(DnsMessage.query("chatgpt.com"));
        assertEquals(2, asked[0]);
    }
}
