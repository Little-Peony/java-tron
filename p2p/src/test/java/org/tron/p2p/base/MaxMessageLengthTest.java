package org.tron.p2p.base;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class MaxMessageLengthTest {

  private static final int FIVE_MIB = 5 * 1024 * 1024;

  @Test
  public void staysAt5MibUpTo5000000() {
    assertEquals(FIVE_MIB, Parameter.maxMessageLength(null));
    assertEquals(FIVE_MIB, Parameter.maxMessageLength("2000000"));
    assertEquals(FIVE_MIB, Parameter.maxMessageLength("5000000"));
  }

  @Test
  public void isTheBlockSizePlus1MibAbove5000000() {
    assertEquals(5_000_001 + 1024 * 1024, Parameter.maxMessageLength("5000001"));
    assertEquals(10_000_000 + 1024 * 1024, Parameter.maxMessageLength(" 10000000 "));
  }

  @Test
  public void fitsAFullBlockMessage() {
    // Type byte, a block message of up to 1,000 bytes over the block size limit, and the
    // CompressMessage wrapper; the decoder rejects lengths equal to the limit or above.
    int largest = 1 + 10_000_000 + 1_000 + 16;
    assertTrue(largest < Parameter.maxMessageLength("10000000"));
  }

  @Test
  public void staysPositiveOrDefaultForValuesJavaTronRejects() {
    assertEquals(FIVE_MIB, Parameter.maxMessageLength("10mb"));
    assertEquals(FIVE_MIB, Parameter.maxMessageLength("-1"));
    assertEquals(Integer.MAX_VALUE, Parameter.maxMessageLength("99999999999"));
  }

  @Test
  public void followsTheJvmProperty() {
    assertEquals(Parameter.maxMessageLength(System.getProperty(Parameter.BLOCK_SIZE_PROPERTY)),
        Parameter.MAX_MESSAGE_LENGTH);
  }
}
