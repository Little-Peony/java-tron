package org.tron.core.config;

import static org.junit.Assert.assertEquals;

import org.junit.Test;
import org.tron.core.config.Parameter.ChainConstant;

public class ChainConstantBlockSizeTest {

  @Test
  public void defaultsTo2000000WithoutValue() {
    assertEquals(2_000_000, ChainConstant.blockSize(null));
  }

  @Test
  public void acceptsValuesFrom2000000To10000000() {
    assertEquals(2_000_000, ChainConstant.blockSize("2000000"));
    assertEquals(5_000_000, ChainConstant.blockSize(" 5000000 "));
    assertEquals(10_000_000, ChainConstant.blockSize("10000000"));
  }

  @Test
  public void blockSizeFollowsTheJvmProperty() {
    assertEquals(ChainConstant.blockSize(System.getProperty("tron.block.size")),
        ChainConstant.BLOCK_SIZE);
  }

  @Test(expected = IllegalArgumentException.class)
  public void rejectsValuesAbove10000000() {
    ChainConstant.blockSize("10000001");
  }

  @Test(expected = IllegalArgumentException.class)
  public void rejectsValuesBelow2000000() {
    ChainConstant.blockSize("1999999");
  }

  @Test(expected = NumberFormatException.class)
  public void rejectsNonNumericValues() {
    ChainConstant.blockSize("5mb");
  }
}
