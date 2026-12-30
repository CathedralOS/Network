# Prepare documents and an independent list of the expected wire paths.
# The guest receives HTML only. Keep the expected list outside nginx's root.
prepare:
	@mkdir -p site/{guide,cards}
	guide=(theme.css {1..14}.svg)
	case "$$MODE" in
	    gallery) media=(poster.svg theme.css {15..27}.svg);;
	    reordered) media=(22.svg poster.svg 20.svg theme.css 18.svg); guide=(3.svg 2.svg 1.svg 4.svg theme.css);;
	    preview) media=(preview.svg theme.css 18.svg);;
	    duplicate) media=(17.svg theme.css 1.svg); : >site/duplicate;;
	    blocked) media=(17.svg theme.css refused.svg);;
	    *) exit 1;;
	esac
	printf 'body{color:#246}\n' >site/cards/theme.css
	for name in poster.svg preview.svg {1..27}.svg; do
	    {
	        printf '<svg xmlns="http://www.w3.org/2000/svg"><title>http://omega.invalid:18184/cards/%s</title>' "$$name"
	        if test "$$name" = poster.svg || test "$$name" = preview.svg; then
	            printf '<!--'
	            printf 'resource%.0s' {1..1024}
	            printf '%s' '-->'
	        fi
	        printf '</svg>\n'
	    } >"site/cards/$$name"
	done
	document() {
	    printf '<!doctype html>\n'
	    for name; do
	        case "$$name" in
	            theme.css) printf '<link rel="stylesheet" href="HTTP://OMEGA.INVALID:18184/cards/theme.css">\n';;
	            refused.svg) printf '<img src="http://other.invalid:18184/cards/1.svg">\n';;
	            poster.svg|preview.svg) printf '<img src="./%s#image">\n' "$$name";;
	            1.svg|22.svg) printf '<img src="/cards/./%s">\n' "$$name";;
	            *) printf '<img src="../cards/%s">\n' "$$name";;
	        esac
	    done
	}
	document "$${media[@]}" >site/cards/index.html
	document "$${guide[@]}" >site/guide/index.html
	printf '%s %s\n' "$${#media[@]}" "$${#guide[@]}" >counts
	{
	    echo /cards/index.html
	    case "$$MODE" in
	        preview) echo /cards/preview.svg;;
	        blocked|duplicate) ;;
	        *) printf '/cards/%s\n' "$${media[@]}";;
	    esac
	} >41910.paths
	{
	    echo /guide/index.html
	    printf '/cards/%s\n' "$${guide[@]}"
	} >41911.paths
