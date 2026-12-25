/*
  SmartPGP : JavaCard implementation of OpenPGP card v3 specification
  https://github.com/ANSSI-FR/SmartPGP

  This program is free software; you can redistribute it and/or
  modify it under the terms of the GNU General Public License
  as published by the Free Software Foundation; either version 2
  of the License, or (at your option) any later version.

  This program is distributed in the hope that it will be useful,
  but WITHOUT ANY WARRANTY; without even the implied warranty of
  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
  GNU General Public License for more details.

  You should have received a copy of the GNU General Public License
  along with this program; if not, write to the Free Software
  Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.
*/

package fr.anssi.smartpgp;

import static fr.anssi.smartpgp.SmartPGPAppletTest.ADMIN_PIN;
import static fr.anssi.smartpgp.SmartPGPAppletTest.USER_PIN;
import static fr.anssi.smartpgp.SmartPGPAppletTest.aid;
import static fr.anssi.smartpgp.SmartPGPAppletTest.command;
import static fr.anssi.smartpgp.SmartPGPAppletTest.getData;
import static fr.anssi.smartpgp.SmartPGPAppletTest.install;
import static fr.anssi.smartpgp.SmartPGPAppletTest.send;
import static fr.anssi.smartpgp.SmartPGPAppletTest.sw;
import static fr.anssi.smartpgp.SmartPGPAppletTest.verify;
import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import com.licel.jcardsim.base.Simulator;
import java.math.BigInteger;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import javacard.framework.ISO7816;
import org.junit.Test;

public class UpgradeTest {

    static final byte[] EC_P256_ATTRIBUTES = {
        0x13, 0x2A, (byte)0x86, 0x48, (byte)0xCE, 0x3D, 0x03, 0x01, 0x07
    };
    static final int EC_P256_POINT_LENGTH = 65;
    static final int EC_P256_COORDINATE_LENGTH = 32;
    static final byte[] WRONG_PIN = "654321".getBytes();

    static final int[] STATE_TAGS = {
        0x004F, 0x005E, 0x0065, 0x006E, 0x007A, 0x00C4, 0x0101, 0x5F50
    };

    static void putData(final Simulator simulator, final int tag, final byte[] data) {
        send(simulator, command(0xDA, tag >> 8, tag & 0xff, data));
    }

    static byte[] sign(final Simulator simulator, final byte[] message) throws Exception {
        verify(simulator, 0x81, USER_PIN);
        final byte[] hash = MessageDigest.getInstance("SHA-256").digest(message);
        return send(simulator, command(0x2A, 0x9E, 0x9A, hash));
    }

    static PublicKey personalise(final Simulator simulator) throws Exception {
        verify(simulator, 0x83, ADMIN_PIN);
        verify(simulator, 0x82, USER_PIN);
        putData(simulator, 0x005B, "Doe<<John".getBytes());
        putData(simulator, 0x005E, "jdoe".getBytes());
        putData(simulator, 0x5F50, "https://example.org/jdoe.asc".getBytes());
        putData(simulator, 0x0101, new byte[] { 1, 2, 3 });
        putData(simulator, 0x00C1, EC_P256_ATTRIBUTES);
        final byte[] fingerprint = new byte[Constants.FINGERPRINT_SIZE];
        Arrays.fill(fingerprint, (byte)0x42);
        putData(simulator, 0x00C7, fingerprint);
        final byte[] generated = send(simulator, command(0x47, 0x80, 0x00, new byte[] { (byte)0xB6, 0x00 }));
        final byte[] point = Arrays.copyOfRange(generated, generated.length - EC_P256_POINT_LENGTH, generated.length);
        assertTrue(checkSignature(point, "before".getBytes(), sign(simulator, "before".getBytes())));
        final byte[] response = simulator.transmitCommand(command(0x20, 0x00, 0x81, WRONG_PIN));
        assertEquals(ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED, sw(response));
        return publicKey(point);
    }

    static List<byte[]> state(final Simulator simulator) {
        final List<byte[]> state = new ArrayList<byte[]>();
        for(final int tag : STATE_TAGS) {
            state.add(getData(simulator, tag));
        }
        return state;
    }

    static void assertSameState(final List<byte[]> expected, final List<byte[]> actual) {
        for(int i = 0; i < STATE_TAGS.length; ++i) {
            assertArrayEquals(String.format("DO %04X", STATE_TAGS[i]), expected.get(i), actual.get(i));
        }
    }

    static PublicKey publicKey(final byte[] point) throws Exception {
        final AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
        parameters.init(new ECGenParameterSpec("secp256r1"));
        final ECPoint w = new ECPoint(
            new BigInteger(1, Arrays.copyOfRange(point, 1, 1 + EC_P256_COORDINATE_LENGTH)),
            new BigInteger(1, Arrays.copyOfRange(point, 1 + EC_P256_COORDINATE_LENGTH, point.length)));
        return KeyFactory.getInstance("EC").generatePublic(
            new ECPublicKeySpec(w, parameters.getParameterSpec(ECParameterSpec.class)));
    }

    static byte[] derInteger(final byte[] raw) {
        final byte[] value = new BigInteger(1, raw).toByteArray();
        final byte[] der = new byte[2 + value.length];
        der[0] = 0x02;
        der[1] = (byte)value.length;
        System.arraycopy(value, 0, der, 2, value.length);
        return der;
    }

    static boolean checkSignature(final byte[] point, final byte[] message, final byte[] raw) throws Exception {
        return checkSignature(publicKey(point), message, raw);
    }

    static boolean checkSignature(final PublicKey key, final byte[] message, final byte[] raw) throws Exception {
        final byte[] r = derInteger(Arrays.copyOfRange(raw, 0, raw.length / 2));
        final byte[] s = derInteger(Arrays.copyOfRange(raw, raw.length / 2, raw.length));
        final byte[] der = new byte[2 + r.length + s.length];
        der[0] = 0x30;
        der[1] = (byte)(r.length + s.length);
        System.arraycopy(r, 0, der, 2, r.length);
        System.arraycopy(s, 0, der, 2 + r.length, s.length);
        final Signature verifier = Signature.getInstance("SHA256withECDSA");
        verifier.initVerify(key);
        verifier.update(message);
        return verifier.verify(der);
    }

    @Test
    public void upgradeKeepsKeysPinsCountersAndDataObjects() throws Exception {
        final Simulator simulator = install(UpgradableSmartPGPApplet.class);
        final PublicKey key = personalise(simulator);
        final List<byte[]> before = state(simulator);

        simulator.upgradeApplet(aid(), UpgradableSmartPGPApplet.class);

        assertTrue(simulator.selectApplet(aid()));
        assertSameState(before, state(simulator));
        assertTrue(checkSignature(key, "after".getBytes(), sign(simulator, "after".getBytes())));
        assertFalse(Arrays.equals(before.get(4), getData(simulator, 0x007A)));
    }

    @Test
    public void unknownFormatAbortsAndRestoresTheOldApplet() throws Exception {
        final Simulator simulator = install(FutureFormatApplet.class);
        final PublicKey key = personalise(simulator);
        final List<byte[]> before = state(simulator);

        try {
            simulator.upgradeApplet(aid(), UpgradableSmartPGPApplet.class);
            fail("upgrade from an unknown format did not abort");
        } catch(final IllegalStateException expected) {
        }

        assertTrue(simulator.selectApplet(aid()));
        assertSameState(before, state(simulator));
        assertTrue(checkSignature(key, "after".getBytes(), sign(simulator, "after".getBytes())));
    }
}
