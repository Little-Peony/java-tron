package org.tron.p2p.base;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class CompressMessagesTest {

  @Test
  public void staysOnWithoutAValue() {
    assertTrue(Parameter.compressMessages(null));
    assertTrue(Parameter.compressMessages(" "));
  }

  @Test
  public void acceptsTrueAndFalseInAnyCase() {
    assertTrue(Parameter.compressMessages(" TRUE "));
    assertFalse(Parameter.compressMessages("false"));
    assertFalse(Parameter.compressMessages(" False "));
  }

  @Test(expected = IllegalArgumentException.class)
  public void rejectsOtherValues() {
    Parameter.compressMessages("off");
  }

  @Test
  public void followsTheJvmProperty() {
    assertEquals(Parameter.compressMessages(System.getProperty(Parameter.COMPRESS_PROPERTY)),
        Parameter.COMPRESS_MESSAGES);
  }
}
