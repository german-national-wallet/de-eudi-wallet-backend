package de.eudiwallet.backend.openapi

import io.swagger.v3.core.converter.ModelConverters
import io.swagger.v3.core.jackson.ModelResolver
import kotlinx.serialization.SerialName
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import tools.jackson.databind.PropertyName
import tools.jackson.databind.cfg.MapperConfig
import tools.jackson.databind.introspect.Annotated
import tools.jackson.databind.introspect.AnnotatedField
import tools.jackson.databind.introspect.AnnotationIntrospectorPair
import tools.jackson.databind.introspect.NopAnnotationIntrospector
import tools.jackson.databind.json.JsonMapper
import kotlin.reflect.full.findAnnotation
import kotlin.reflect.full.memberProperties

@Configuration
class ModelConvertersConfig {
    @Bean
    fun registerSerialNameModelResolver(): ModelResolver {
        val builder = JsonMapper.builder().findAndAddModules()

        val introspectorPair =
            AnnotationIntrospectorPair(
                KotlinxSerialNameIntrospector(),
                builder.annotationIntrospector(),
            )
        return ModelResolver(builder.annotationIntrospector(introspectorPair).build())
    }

    @Bean
    fun modelConverters(modelResolver: ModelResolver?): ModelConverters {
        val converters = ModelConverters()
        converters.addConverter(modelResolver)
        return converters
    }
}

class KotlinxSerialNameIntrospector : NopAnnotationIntrospector() {
    override fun findNameForSerialization(
        config: MapperConfig<*>,
        a: Annotated,
    ): PropertyName? = findSerialName(a)

    override fun findNameForDeserialization(
        config: MapperConfig<*>,
        a: Annotated,
    ): PropertyName? = findSerialName(a)

    private fun findSerialName(a: Annotated): PropertyName? {
        val property =
            (a as? AnnotatedField)?.declaringClass?.kotlin?.memberProperties
                ?.filterIsInstance<kotlin.reflect.KProperty1<Any, *>>()
                ?.firstOrNull { it.name == a.name }

        return property?.findAnnotation<SerialName>()?.value?.let { PropertyName(it) }
    }
}
