package androidx.annotation;
import java.lang.annotation.*;
/** Minimal compile-time stub (SOURCE retention) so TdApi.java builds without AndroidX. */
@Documented @Retention(RetentionPolicy.SOURCE) @Target({ElementType.ANNOTATION_TYPE})
public @interface IntDef { int[] value() default {}; boolean flag() default false; boolean open() default false; }
