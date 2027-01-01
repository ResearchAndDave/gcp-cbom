; Formal SMT-LIB 2 verification of gcp-cbom cryptographic readiness and lattice invariants.
; Every theorem is proved by refutation: asserting the negation must yield `unsat`.
; Run standalone: `z3 formal/policy.smt2`

(set-logic ALL)

(declare-datatypes ((QStatus 0)) (
  ((QUnknown) (QSafe) (QVuln) (QWeak))
))

(declare-datatypes ((CStatus 0)) (
  ((CUnknown) (CCompliant) (CNonCompliant))
))

(declare-datatypes ((AlgKind 0)) (
  ((KindBroken)
   (KindAsymClassical)
   (KindSymWeak)
   (KindSymStrong128)
   (KindSymCNSA2)
   (KindPQCSubCNSA)
   (KindPQCCNSA2)
   (KindUnknown))
))

; Total rank encoding matching WorstQuantumStatus / WorstCNSA2Status in internal/catalog/algorithms.go
(define-fun q-rank ((q QStatus)) Int
  (ite (= q QWeak) 4
  (ite (= q QVuln) 3
  (ite (= q QSafe) 2
  1))))

(define-fun c-rank ((c CStatus)) Int
  (ite (= c CNonCompliant) 3
  (ite (= c CCompliant) 2
  1)))

(define-fun worst-q ((a QStatus) (b QStatus)) QStatus
  (ite (>= (q-rank a) (q-rank b)) a b))

(define-fun worst-c ((a CStatus) (b CStatus)) CStatus
  (ite (>= (c-rank a) (c-rank b)) a b))

(define-fun eval-q ((k AlgKind) (classicalBits Int) (nistLevel Int) (hasBrokenToken Bool)) QStatus
  (ite (or hasBrokenToken (= k KindBroken) (= k KindSymWeak) (and (> classicalBits 0) (< classicalBits 112)))
       QWeak
  (ite (= k KindAsymClassical)
       QVuln
  (ite (or (= k KindPQCCNSA2) (= k KindPQCSubCNSA) (= k KindSymCNSA2) (= k KindSymStrong128) (>= nistLevel 1))
       QSafe
       QUnknown))))

(define-fun eval-c ((k AlgKind) (classicalBits Int) (nistLevel Int) (hasBrokenToken Bool)) CStatus
  (ite (or hasBrokenToken (= k KindBroken) (= k KindSymWeak) (and (> classicalBits 0) (< classicalBits 112)))
       CNonCompliant
  (ite (or (= k KindPQCCNSA2) (= k KindSymCNSA2))
       CCompliant
  (ite (or (= k KindAsymClassical) (= k KindPQCSubCNSA) (= k KindSymStrong128))
       CNonCompliant
       CUnknown))))

; Theorem 1: WorstQuantumStatus forms a join-semilattice (commutative, associative, idempotent, inflationary)
(push)
(declare-const x QStatus)
(declare-const y QStatus)
(declare-const z QStatus)
(assert (not (and
  (= (worst-q x x) x)
  (= (worst-q x y) (worst-q y x))
  (= (worst-q (worst-q x y) z) (worst-q x (worst-q y z)))
  (>= (q-rank (worst-q x y)) (q-rank x))
  (>= (q-rank (worst-q x y)) (q-rank y))
  (= (worst-q QWeak x) QWeak)
)))
(check-sat)
(pop)

; Theorem 2: WorstCNSA2Status forms a join-semilattice (commutative, associative, idempotent, non-compliant absorbing)
(push)
(declare-const a CStatus)
(declare-const b CStatus)
(declare-const c CStatus)
(assert (not (and
  (= (worst-c a a) a)
  (= (worst-c a b) (worst-c b a))
  (= (worst-c (worst-c a b) c) (worst-c a (worst-c b c)))
  (>= (c-rank (worst-c a b)) (c-rank a))
  (>= (c-rank (worst-c a b)) (c-rank b))
  (= (worst-c CNonCompliant a) CNonCompliant)
)))
(check-sat)
(pop)

; Theorem 3: CNSA 2.0 compliance always implies Quantum-Safe (never Weak, Vulnerable, or Unknown)
(push)
(declare-const k AlgKind)
(declare-const bits Int)
(declare-const nist Int)
(declare-const broken Bool)
(assert (not (=> (= (eval-c k bits nist broken) CCompliant)
                 (= (eval-q k bits nist broken) QSafe))))
(check-sat)
(pop)

; Theorem 4: Broken primitives/tokens or <112-bit classical security always dominate into Weak + Non-Compliant
(push)
(declare-const k AlgKind)
(declare-const bits Int)
(declare-const nist Int)
(declare-const broken Bool)
(assert (not (=> (or broken (= k KindBroken) (and (> bits 0) (< bits 112)))
                 (and (= (eval-q k bits nist broken) QWeak)
                      (= (eval-c k bits nist broken) CNonCompliant)))))
(check-sat)
(pop)

; Theorem 5: Classical asymmetric algorithms (RSA / ECDSA / EdDSA / DH / ECDH) are never Quantum-Safe and never CNSA 2.0 compliant
(push)
(declare-const bits Int)
(declare-const broken Bool)
(assert (not (and
  (not (= (eval-q KindAsymClassical bits 0 broken) QSafe))
  (= (eval-c KindAsymClassical bits 0 broken) CNonCompliant)
)))
(check-sat)
(pop)

; Theorem 6: Conservative dependency propagation preserves worst-case risk across arbitrary 2-hop chains
(push)
(declare-const q1 QStatus)
(declare-const q2 QStatus)
(declare-const c1 CStatus)
(declare-const c2 CStatus)
(assert (not (=> (and (or (= q1 QWeak) (= q1 QVuln))
                      (= c1 CNonCompliant))
                 (and (>= (q-rank (worst-q q1 q2)) (q-rank QVuln))
                      (= (worst-c c1 c2) CNonCompliant)))))
(check-sat)
(pop)
