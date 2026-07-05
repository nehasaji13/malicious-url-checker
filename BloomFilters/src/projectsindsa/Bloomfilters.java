package projectsindsa;

import java.util.BitSet;

public class Bloomfilters {
    private final BitSet bits;//storing it in bits 
    private final int size;//total bits in the filter
    private final int k; // number of hash functions

    public Bloomfilters(int expectedElements, double falsePositiveRate) {
        this.size = Math.max(64, (int) Math.ceil(-(expectedElements * Math.log(falsePositiveRate)) / (Math.pow(Math.log(2), 2))));
        this.k = Math.max(1, (int) Math.round((size / (double) expectedElements) * Math.log(2)));
        this.bits = new BitSet(size);
        // here we are setting the size to the formula size =n.ln(p)/(ln2)^2 64 bits 
        // the value of hash function we are giving by formula size(ln2)/expected elements​
    }

    private int hash1(String s) {
        int h = 0;
        for (char c : s.toCharArray()) h = (h * 31) + c;// as 31 is the prime number and it prevents collisions
        return Math.abs(h);
    }

    private int hash2(String s) {
        int h = 5381;// as using this number prevents many collisions
        for (char c : s.toCharArray()) h = ((h << 5) + h) + c;// it moves the bits towards left 5 
        return Math.abs(h);
    }

    private int ithHash(String s, int i) {//This function generates the index (position) in the Bloom filter’s bit 
    	long h1 = hash1(s);  //array where this particular hash function (the i-th one) would map the string s
        long h2 = hash2(s);
        long combined = (h1 + (long) i * h2) % size;// gives multiple hash indices
        return (int) combined;// here we are double hashing
    }

    public void add(String s) {//
        for (int i = 0; i < k; i++) bits.set(ithHash(s, i));// here if  a URL is added at that indice it turns to 1
    }

    public boolean contains(String s) {// here we are checking if the string we entered is in the bloom filter or not 
        for (int i = 0; i < k; i++) {
            if (!bits.get(ithHash(s, i))) return false;
        }
        return true;
    }

    public int getBitSize() { return size; }
    public int getHashCount() { return k; }
}