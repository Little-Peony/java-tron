package org.tron.p2p.connection.socket;

import org.junit.Assert;
import org.junit.Test;

public class P2pChannelInitializerRcvBufTest {

  private static final int DEFAULT_BYTES = 256 * 1024;

  @Test
  public void testMissingOrMalformedValueKeepsDefault() {
    Assert.assertEquals(DEFAULT_BYTES, P2pChannelInitializer.resolveRcvBuf(null));
    Assert.assertEquals(DEFAULT_BYTES, P2pChannelInitializer.resolveRcvBuf(""));
    Assert.assertEquals(DEFAULT_BYTES, P2pChannelInitializer.resolveRcvBuf("  "));
    Assert.assertEquals(DEFAULT_BYTES, P2pChannelInitializer.resolveRcvBuf("256k"));
  }

  @Test
  public void testExplicitValueIsUsed() {
    Assert.assertEquals(0, P2pChannelInitializer.resolveRcvBuf("0"));
    Assert.assertEquals(-1, P2pChannelInitializer.resolveRcvBuf("-1"));
    Assert.assertEquals(1048576, P2pChannelInitializer.resolveRcvBuf(" 1048576 "));
  }

  @Test
  public void testPropertyNameIsStable() {
    Assert.assertEquals("tron.p2p.rcvbuf", P2pChannelInitializer.RCVBUF_PROPERTY);
  }
}
